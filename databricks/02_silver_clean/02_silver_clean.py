# Databricks notebook source
# /// script
# [tool.databricks.environment]
# environment_version = "6"
# ///
# MAGIC %md
# MAGIC # 02 Silver clean: validated vulnerability associations
# MAGIC
# MAGIC **Purpose.** Turn the raw Bronze records into clean, typed, checked rows that every later stage can trust.
# MAGIC We port our Phase 2 DuckDB cleaning rules to PySpark, check that they give the same counts, and add two Phase 3 labels
# MAGIC that came out of our Phase 3 review: malware reports and advisories linked to the wrong ecosystem.
# MAGIC
# MAGIC **Input.** `<catalog>.bronze.associations_raw` from `01_bronze_ingest`.
# MAGIC
# MAGIC **Outputs.**
# MAGIC - `<catalog>.silver.associations`: one row per distinct cleaned record (ecosystem, package, version, advisory and payload), partitioned by ecosystem.
# MAGIC - `<catalog>.silver.quarantine`: rows that fail identifier checks (0 expected).
# MAGIC - `<catalog>.silver.column_profile`: before and after profile of every column.
# MAGIC - `<catalog>.silver.quality_checks`: every validation check with expected and observed values.
# MAGIC - `<catalog>.silver.duplicate_examples`: real examples of the exact duplicates we removed.
# MAGIC
# MAGIC **Run order.** Run after `01_bronze_ingest`. Rebuilding Silver replaces only the Silver tables listed above.

# COMMAND ----------

import datetime
import os
import time

from pyspark.sql import Window
from pyspark.sql import functions as F

IS_DATABRICKS = "DATABRICKS_RUNTIME_VERSION" in os.environ

dbutils.widgets.text("catalog", "workspace", "Unity Catalog name")
CATALOG = dbutils.widgets.get("catalog").strip()

BRONZE_TABLE = f"{CATALOG}.bronze.associations_raw"
SILVER_TABLE = f"{CATALOG}.silver.associations"
QUARANTINE_TABLE = f"{CATALOG}.silver.quarantine"
PROFILE_TABLE = f"{CATALOG}.silver.column_profile"
CHECKS_TABLE = f"{CATALOG}.silver.quality_checks"
DUPLICATES_TABLE = f"{CATALOG}.silver.duplicate_examples"

SOURCE_COLUMNS = ["package_name", "package_manager", "version_name", "vuln_id", "vuln_impact", "vuln_description"]
IDENTIFIERS = ["package_name", "package_manager", "version_name", "vuln_id"]
ECOSYSTEMS = ["npm", "pypi", "cargo", "rubygems"]

# Phase 2 results on the same source (results/cleaning.json). Silver must reproduce them.
PHASE2 = {
    "raw_rows": 911_279,
    "clean_rows": 884_137,
    "duplicates_removed": 27_142,
    "quarantined": 0,
    "conflicting_key_groups": 0,
    "score_status": {"valid_recorded": 665_288, "zero_recorded": 218_849},
    "clean_rows_by_ecosystem": {"cargo": 2_735, "npm": 375_126, "pypi": 448_966, "rubygems": 57_310},
}

# Advisory databases that belong to one ecosystem. A PYSEC advisory on a Cargo crate cannot be right.
# GHSA, CVE, OSV and MAL cover many ecosystems, so they are checked against OSV records in 04_secondary_data.
HOME_ECOSYSTEM = {
    "PYSEC": "pypi", "RUSTSEC": "cargo", "HSEC": "hackage", "RSEC": "cran",
    "DSA": "debian", "DLA": "debian", "UBUNTU": "ubuntu", "USN": "ubuntu", "GO": "go",
}

checks = []
timings = {}


def record_check(stage, name, expected, observed):
    passed = expected == observed
    checks.append({"stage": stage, "check": name, "expected": str(expected), "observed": str(observed), "passed": passed})
    print(("PASS " if passed else "FAIL ") + f"[{stage}] {name}: expected {expected}, observed {observed}")
    return passed


bronze = spark.table(BRONZE_TABLE)
print("Reading", BRONZE_TABLE)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1. Profile the data before cleaning
# MAGIC For every source column: rows, nulls, blanks, extra spaces at the ends, carriage returns, distinct values and text length.
# MAGIC This is the "before" half of our before and after record.

# COMMAND ----------

started = time.perf_counter()


def profile(df, columns, stage):
    rows = []
    total = df.count()
    for column in columns:
        c = F.col(column).cast("string")
        stats = df.agg(
            F.sum(F.when(c.isNull(), 1).otherwise(0)).alias("null_rows"),
            F.sum(F.when(c.isNotNull() & (F.trim(c) == ""), 1).otherwise(0)).alias("blank_rows"),
            F.sum(F.when(c.isNotNull() & (c != F.trim(c)), 1).otherwise(0)).alias("rows_with_outer_spaces"),
            F.sum(F.when(c.contains("\r"), 1).otherwise(0)).alias("rows_with_carriage_return"),
            F.countDistinct(c).alias("distinct_values"),
            F.min(F.length(c)).alias("min_length"),
            F.expr(f"percentile(length(CAST(`{column}` AS STRING)), 0.5)").alias("median_length"),
            F.max(F.length(c)).alias("max_length"),
        ).first().asDict()
        rows.append({"stage": stage, "column": column, "rows": total, **{k: float(v or 0) for k, v in stats.items()}})
    return rows


profile_rows = profile(bronze, SOURCE_COLUMNS, "before_cleaning")

raw_rows = bronze.count()
raw_distinct_payloads = bronze.select(*SOURCE_COLUMNS).distinct().count()
repeated_key_groups = (
    bronze.groupBy(*IDENTIFIERS).count().filter("count > 1").count()
)
print(f"Raw rows: {raw_rows:,}")
print(f"Distinct full records: {raw_distinct_payloads:,} (so {raw_rows - raw_distinct_payloads:,} exact repeats)")
print(f"Ecosystem/package/version/advisory keys that appear more than once: {repeated_key_groups:,}")

non_numeric_scores = bronze.filter(
    F.col("vuln_impact").isNotNull() & (F.trim("vuln_impact") != "") & F.expr("try_cast(vuln_impact AS DOUBLE)").isNull()
).count()
print(f"Non-empty scores that are not numbers: {non_numeric_scores:,}")

timings["profile_before_s"] = round(time.perf_counter() - started, 1)
display(spark.createDataFrame(profile_rows))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2. Normalize text and classify scores (same rules as Phase 2)
# MAGIC - Trim spaces at the ends of the four identifiers. Package names, versions and advisory IDs keep their case.
# MAGIC - Lowercase only the ecosystem label.
# MAGIC - Turn Windows line breaks in descriptions into plain `\n`.
# MAGIC - Parse the score as a number. `score_status` records whether it was valid, zero, missing, not a number or out of range.
# MAGIC   We never fill in a missing or zero score: a recorded 0 stays a 0 and does not mean "safe".
# MAGIC - Put each score in a band: Zero recorded, Low (above 0 and below 4), Medium (4 to below 7), High (7 to below 9), Critical (9 to 10).
# MAGIC - Build stable keys: package = ecosystem + name; version = package + version; association = version + advisory.

# COMMAND ----------

started = time.perf_counter()

normalized = (
    bronze.select(
        "source_row",
        F.trim("package_name").alias("package_name"),
        F.lower(F.trim("package_manager")).alias("package_manager"),
        F.trim("version_name").alias("version_name"),
        F.trim("vuln_id").alias("vuln_id"),
        F.col("vuln_impact").alias("vuln_impact_raw"),
        F.regexp_replace(F.regexp_replace("vuln_description", "\r\n", "\n"), "\r", "\n").alias("vuln_description"),
        F.expr("try_cast(nullif(trim(vuln_impact), '') AS DOUBLE)").alias("parsed_score"),
        F.sha2(F.to_json(F.struct(*SOURCE_COLUMNS)), 256).alias("raw_record_hash"),
    )
    .withColumn(
        "score_status",
        F.when(F.col("vuln_impact_raw").isNull() | (F.trim("vuln_impact_raw") == ""), "missing")
        .when(F.col("parsed_score").isNull() | F.isnan("parsed_score")
              | (F.abs("parsed_score") == float("inf")), "invalid_numeric")
        .when((F.col("parsed_score") < 0) | (F.col("parsed_score") > 10), "out_of_range")
        .when(F.col("parsed_score") == 0, "zero_recorded")
        .otherwise("valid_recorded"),
    )
    .withColumn(
        "quarantine_reason",
        F.when(F.col("package_name").isNull() | (F.col("package_name") == ""), "missing_package_name")
        .when(F.col("version_name").isNull() | (F.col("version_name") == ""), "missing_version_name")
        .when(F.col("vuln_id").isNull() | (F.col("vuln_id") == ""), "missing_vuln_id")
        .when(F.col("package_manager").isNull() | ~F.col("package_manager").isin(ECOSYSTEMS),
              "unsupported_or_missing_ecosystem"),
    )
    .withColumn(
        "severity_score",
        F.when(F.col("score_status").isin("valid_recorded", "zero_recorded"), F.col("parsed_score")),
    )
    .withColumn(
        "severity_band",
        F.when(F.col("score_status") == "missing", "Missing")
        .when(F.col("score_status").isin("invalid_numeric", "out_of_range"), "Invalid")
        .when(F.col("parsed_score") == 0, "Zero recorded")
        .when(F.col("parsed_score") < 4, "Low")
        .when(F.col("parsed_score") < 7, "Medium")
        .when(F.col("parsed_score") < 9, "High")
        .otherwise("Critical"),
    )
    .withColumn("association_key_hash", F.sha2(F.to_json(F.struct(
        F.col("package_manager").alias("ecosystem"), F.col("package_name").alias("package"),
        F.col("version_name").alias("version"), F.col("vuln_id").alias("advisory"))), 256))
    .withColumn("package_key_hash", F.sha2(F.to_json(F.struct(
        F.col("package_manager").alias("ecosystem"), F.col("package_name").alias("package"))), 256))
    .withColumn("version_key_hash", F.sha2(F.to_json(F.struct(
        F.col("package_manager").alias("ecosystem"), F.col("package_name").alias("package"),
        F.col("version_name").alias("version"))), 256))
)

identifier_changes = bronze.agg(*[
    F.sum(F.when(F.col(c) != F.trim(c), 1).otherwise(0)).alias(c) for c in IDENTIFIERS
]).first().asDict()
print("Identifiers changed by trimming:", identifier_changes)
timings["normalize_s"] = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Quarantine bad identifiers and remove exact duplicates
# MAGIC - A row goes to quarantine if a package name, version or advisory ID is missing, or the ecosystem is not one of our four.
# MAGIC - An **exact duplicate** is a row whose whole cleaned record (all six fields) matches another row. We keep one copy and store
# MAGIC   how many copies there were (`source_multiplicity`) and where the first one was (`first_source_row`).
# MAGIC - We do **not** remove rows just because they share an advisory ID: one advisory affecting many versions is real information
# MAGIC   (this was a dead end in Phase 2).
# MAGIC - If two rows share ecosystem, package, version and advisory but differ in score or description, both are kept and flagged
# MAGIC   `payload_conflict`, instead of us picking one.

# COMMAND ----------

started = time.perf_counter()

quarantine = normalized.filter(F.col("quarantine_reason").isNotNull())

payload_columns = [
    "package_name", "package_manager", "version_name", "vuln_id", "vuln_impact_raw", "vuln_description",
    "score_status", "severity_score", "severity_band", "association_key_hash", "package_key_hash", "version_key_hash",
]
deduplicated = (
    normalized.filter(F.col("quarantine_reason").isNull())
    .groupBy(*payload_columns)
    .agg(
        F.min("source_row").alias("first_source_row"),
        F.min("raw_record_hash").alias("representative_raw_record_hash"),
        F.count(F.lit(1)).alias("source_multiplicity"),
    )
    .withColumn(
        "payload_conflict",
        F.count(F.lit(1)).over(Window.partitionBy("package_manager", "package_name", "version_name", "vuln_id")) > 1,
    )
)
timings["dedupe_plan_s"] = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. Add the Phase 3 labels: record type and ecosystem link check
# MAGIC Our Phase 3 review of the Phase 2 data found two problems that change how the numbers should be read.
# MAGIC We label them here and **do not delete anything**, so every later stage can show results with and without them.
# MAGIC
# MAGIC - `advisory_source`: the prefix of the advisory ID (GHSA, PYSEC, CVE, MAL, ...).
# MAGIC - `record_type`: `malicious_package_report` for `MAL-` IDs (reports of packages published as malware), otherwise
# MAGIC   `vulnerability_advisory`. Malware reports have no severity score, which explains many recorded zeros.
# MAGIC - `ecosystem_link_check`:
# MAGIC   - `consistent`: the advisory database belongs to the same ecosystem as the package (for example PYSEC on a PyPI package);
# MAGIC   - `mismatch`: the advisory database belongs to a different ecosystem (for example PYSEC on a Cargo crate);
# MAGIC   - `needs_osv_check`: a multi-ecosystem source such as GHSA or CVE. These are checked against OSV records in `04_secondary_data`.

# COMMAND ----------

def home_ecosystem(source_column):
    """Return the one ecosystem an advisory database belongs to, or NULL for multi-ecosystem sources."""
    expression = None
    for source, ecosystem in HOME_ECOSYSTEM.items():
        condition = F.col(source_column) == source
        expression = F.when(condition, ecosystem) if expression is None else expression.when(condition, ecosystem)
    return expression


silver = (
    deduplicated
    .withColumn("advisory_source", F.upper(F.regexp_extract("vuln_id", r"^([A-Za-z]+)-", 1)))
    .withColumn("advisory_source", F.when(F.col("advisory_source") == "", "OTHER").otherwise(F.col("advisory_source")))
    .withColumn("record_type", F.when(F.col("advisory_source") == "MAL", "malicious_package_report")
                .otherwise("vulnerability_advisory"))
    .withColumn("advisory_home_ecosystem", home_ecosystem("advisory_source"))
    .withColumn(
        "ecosystem_link_check",
        F.when(F.col("advisory_home_ecosystem").isNull(), "needs_osv_check")
        .when(F.col("advisory_home_ecosystem") == F.col("package_manager"), "consistent")
        .otherwise("mismatch"),
    )
    .withColumn("silver_built_at", F.current_timestamp())
)

started = time.perf_counter()
(silver.write.mode("overwrite").option("overwriteSchema", "true")
 .partitionBy("package_manager").saveAsTable(SILVER_TABLE))
quarantine.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(QUARANTINE_TABLE)
timings["write_silver_s"] = round(time.perf_counter() - started, 1)
print(f"Wrote {SILVER_TABLE} and {QUARANTINE_TABLE} in {timings['write_silver_s']} s")

silver_table = spark.table(SILVER_TABLE)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5. Validate Silver after cleaning
# MAGIC Every check compares the result with the Phase 2 numbers from the same source, or with a rule that must always hold.

# COMMAND ----------

started = time.perf_counter()
stage = "after_cleaning"

clean_rows = silver_table.count()
quarantined_rows = spark.table(QUARANTINE_TABLE).count()
represented = silver_table.agg(F.sum("source_multiplicity")).first()[0]

record_check(stage, "raw rows", PHASE2["raw_rows"], raw_rows)
record_check(stage, "rows kept", PHASE2["clean_rows"], clean_rows)
record_check(stage, "exact duplicates removed", PHASE2["duplicates_removed"], represented - clean_rows)
record_check(stage, "rows quarantined", PHASE2["quarantined"], quarantined_rows)
record_check(stage, "raw rows = kept copies + quarantined", raw_rows, represented + quarantined_rows)
record_check(stage, "conflicting key groups", PHASE2["conflicting_key_groups"],
             silver_table.filter("payload_conflict").select("association_key_hash").distinct().count())

key_nulls = silver_table.agg(*[F.sum(F.when(F.col(c).isNull() | (F.col(c) == ""), 1).otherwise(0)).alias(c)
                               for c in IDENTIFIERS]).first().asDict()
record_check(stage, "null or blank identifiers", {c: 0 for c in IDENTIFIERS}, key_nulls)

record_check(stage, "repeated full records after cleaning", 0,
             clean_rows - silver_table.select(*payload_columns).distinct().count())
record_check(stage, "association key unique when no conflict", 0,
             silver_table.filter(~F.col("payload_conflict")).groupBy("association_key_hash").count()
             .filter("count > 1").count())

status_counts = {r["score_status"]: r["count"] for r in silver_table.groupBy("score_status").count().collect()}
record_check(stage, "score status counts", PHASE2["score_status"], dict(sorted(status_counts.items())))

score_range = silver_table.agg(F.min("severity_score"), F.max("severity_score")).first()
record_check(stage, "scores inside 0..10", True, score_range[0] >= 0 and score_range[1] <= 10)

by_ecosystem = {r["package_manager"]: r["count"] for r in silver_table.groupBy("package_manager").count().collect()}
record_check(stage, "rows kept per ecosystem", PHASE2["clean_rows_by_ecosystem"], dict(sorted(by_ecosystem.items())))

profile_rows += profile(silver_table, ["package_name", "package_manager", "version_name", "vuln_id",
                                       "vuln_impact_raw", "vuln_description"], "after_cleaning")
timings["validate_s"] = round(time.perf_counter() - started, 1)

checks_df = spark.createDataFrame(checks)
checks_df.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(CHECKS_TABLE)
spark.createDataFrame(profile_rows).write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(PROFILE_TABLE)
display(checks_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6. Real examples of what cleaning removed and flagged
# MAGIC These examples go into our README and slides, so the cleaning decisions are shown with actual rows, not only counts.

# COMMAND ----------

duplicate_examples = (
    silver_table.filter("source_multiplicity > 1")
    .select("package_manager", "package_name", "version_name", "vuln_id", "severity_score",
            "source_multiplicity", "first_source_row")
    .orderBy(F.desc("source_multiplicity"), "package_name", "version_name")
    .limit(20)
)
duplicate_examples.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(DUPLICATES_TABLE)
print("Exact duplicates by ecosystem (extra copies removed):")
display(silver_table.filter("source_multiplicity > 1").groupBy("package_manager")
        .agg(F.count(F.lit(1)).alias("records_with_copies"),
             F.sum(F.col("source_multiplicity") - 1).alias("extra_copies_removed")))
display(duplicate_examples)

# COMMAND ----------

print("Malware reports vs vulnerability advisories, by ecosystem:")
display(
    silver_table.groupBy("package_manager", "record_type")
    .agg(F.count(F.lit(1)).alias("rows"),
         F.countDistinct("vuln_id").alias("advisory_ids"),
         F.countDistinct("package_name").alias("packages"),
         F.round(100 * F.avg(F.when(F.col("score_status") == "zero_recorded", 1).otherwise(0)), 1).alias("pct_zero_score"))
    .orderBy("package_manager", "record_type")
)

print("Ecosystem link check, by ecosystem and advisory source:")
display(
    silver_table.groupBy("package_manager", "advisory_source", "ecosystem_link_check")
    .agg(F.count(F.lit(1)).alias("rows"), F.countDistinct("vuln_id").alias("advisory_ids"))
    .orderBy("package_manager", F.desc("advisory_ids"))
)

print("Examples of mismatched links (advisory database from another ecosystem):")
display(
    silver_table.filter("ecosystem_link_check = 'mismatch'")
    .select("package_manager", "package_name", "version_name", "vuln_id", "severity_score",
            F.substring("vuln_description", 1, 100).alias("description_start"))
    .orderBy("package_manager", "package_name", "version_name")
    .limit(15)
)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7. Send back
# MAGIC Copy the printed summary into our team chat. It holds counts and check results only.

# COMMAND ----------

failed = [c["check"] for c in checks if not c["passed"]]
summary = (silver_table.groupBy("record_type", "ecosystem_link_check").count()
           .orderBy("record_type", "ecosystem_link_check").collect())
print("=== 02 Silver summary ===")
print("Silver table:", SILVER_TABLE)
print(f"Raw rows {raw_rows:,} -> kept {clean_rows:,} | duplicates removed {represented - clean_rows:,} | quarantined {quarantined_rows:,}")
print("Checks passed:", len(checks) - len(failed), "of", len(checks), "| failed:", failed or "none")
for row in summary:
    print(f"  {row['record_type']:<26} {row['ecosystem_link_check']:<16} {row['count']:>9,}")
print("Timings (seconds):", timings)