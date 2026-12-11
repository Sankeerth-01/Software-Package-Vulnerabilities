# Databricks notebook source
# /// script
# [tool.databricks.environment]
# environment_version = "6"
# ///
# MAGIC %md
# MAGIC # 04 Secondary data: OSV advisory records and package registry release history
# MAGIC
# MAGIC **Purpose.** Add two real, small secondary sources that explain and check our primary data:
# MAGIC
# MAGIC | Source | What it adds | Join key |
# MAGIC | --- | --- | --- |
# MAGIC | **OSV.dev advisory records** (bulk export, filtered to our advisory IDs) | publication date, aliases (CVE), CVSS vectors, GitHub severity label, CWE weakness IDs, the exact ecosystem and package each advisory affects, fixed versions | `vuln_id` = OSV `id` |
# MAGIC | **Package registries** (npm, PyPI, crates.io, RubyGems official APIs) | release date of every version, yanked/deprecated flags, downloads and dependents where the registry publishes them | ecosystem + package name (+ version) |
# MAGIC
# MAGIC **Why.** OSV lets us check every association (is this advisory really about this package?), explains zero scores, and gives dates.
# MAGIC Registry dates let us study release activity around advisories (improvement areas 14 and 15) and find widely used packages
# MAGIC that have stopped releasing (area 13). Both are needed for use case 1 and use case 2.
# MAGIC
# MAGIC **Inputs.**
# MAGIC - `<catalog>.silver.associations` (02), `<catalog>.gold.advisory_profile` and `<catalog>.gold.package_profile` (03)
# MAGIC - Files in `/Volumes/<catalog>/bronze/raw_files/secondary/`, made by `tools/fetch_osv_records.py` and `tools/fetch_registry_metadata.py`:
# MAGIC   `osv_records.jsonl.gz`, `osv_manifest.json`, `registry_packages.csv.gz`, `registry_versions.csv.gz`, `registry_manifest.json`
# MAGIC
# MAGIC **Outputs.** Bronze copies of both sources, `silver.osv_advisories`, `silver.osv_affected`, `silver.registry_versions`,
# MAGIC `silver.registry_packages`, `gold.associations_validated`, `gold.advisory_enriched`, `gold.package_profile_enriched`,
# MAGIC `gold.fix_release_timing`, `gold.secondary_match_report`, `gold.ecosystem_summary_validated`.
# MAGIC
# MAGIC **Run order.** After `03_gold_build`. Upload the five files first (see section 0).

# COMMAND ----------

# MAGIC %pip install cvss==3.6

# COMMAND ----------

import json
import os
import time

from pyspark.sql import Window
from pyspark.sql import functions as F
from pyspark.sql import types as T

dbutils.widgets.text("catalog", "workspace", "Unity Catalog name")
dbutils.widgets.text("secondary_dir", "", "Folder with the secondary files (blank = default volume folder)")
CATALOG = dbutils.widgets.get("catalog").strip()
SECONDARY_DIR = dbutils.widgets.get("secondary_dir").strip() or f"/Volumes/{CATALOG}/bronze/raw_files/secondary"

OUR_TO_OSV = {"npm": "npm", "pypi": "PyPI", "rubygems": "RubyGems", "cargo": "crates.io"}
timings = {}


def save(df, full_name, partition_by=None):
    writer = df.write.mode("overwrite").option("overwriteSchema", "true")
    if partition_by:
        writer = writer.partitionBy(partition_by)
    writer.saveAsTable(full_name)
    print(f"Saved {full_name}: {spark.table(full_name).count():,} rows")


def normalized_name(ecosystem_col, name_col):
    """Registry name rules: PyPI treats - _ . as the same and ignores case; crates.io treats - and _ as the same."""
    lower = F.lower(F.trim(name_col))
    return (F.when(ecosystem_col == "pypi", F.regexp_replace(lower, r"[-_.]+", "-"))
            .when(ecosystem_col == "cargo", F.regexp_replace(lower, "_", "-"))
            .otherwise(lower))


def our_ecosystem(osv_ecosystem_col):
    return (F.when(osv_ecosystem_col == "npm", "npm").when(osv_ecosystem_col == "PyPI", "pypi")
            .when(osv_ecosystem_col == "RubyGems", "rubygems").when(osv_ecosystem_col == "crates.io", "cargo")
            .otherwise(F.lower(osv_ecosystem_col)))


for name in ["osv_records.jsonl.gz", "osv_manifest.json", "registry_packages.csv.gz", "registry_versions.csv.gz",
             "registry_manifest.json"]:
    path = os.path.join(SECONDARY_DIR, name)
    print(("found   " if os.path.exists(path) else "MISSING ") + path)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 0. Getting the files (done once)
# MAGIC The two scripts in `tools/` download the sources and keep only what matches our data. We ran them from a laptop because
# MAGIC Databricks Free Edition only allows outbound internet to some trusted sites. Then:
# MAGIC 1. In **Catalog**, open `workspace` > `bronze` > **Volumes** > `raw_files`, click **Create directory**, name it `secondary`.
# MAGIC 2. Open `secondary`, click **Upload to this volume**, and upload the five files from `data/secondary/` in our repo.
# MAGIC
# MAGIC The manifests record when and from where each file was downloaded, with SHA256 hashes of the OSV archives.

# COMMAND ----------

osv_manifest = json.load(open(os.path.join(SECONDARY_DIR, "osv_manifest.json")))
registry_manifest = json.load(open(os.path.join(SECONDARY_DIR, "registry_manifest.json")))
print("OSV retrieved:", osv_manifest["retrieved_at_utc"], "| matched", osv_manifest["matched_advisory_ids"], "of",
      osv_manifest["our_advisory_ids"], "advisory IDs")
for archive in osv_manifest["archives"]:
    print(f"  {archive['url']}  {archive['bytes']:,} bytes  sha256 {archive['sha256'][:16]}...")
print("Registries retrieved:", registry_manifest["started_at_utc"], "to", registry_manifest["finished_at_utc"])
print("  by ecosystem:", registry_manifest["by_ecosystem"])

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1. Bronze copies of the secondary sources
# MAGIC OSV records are stored as the original JSON text, one row per advisory, so nothing is lost before parsing.

# COMMAND ----------

started = time.perf_counter()
osv_raw = (spark.read.text(os.path.join(SECONDARY_DIR, "osv_records.jsonl.gz"))
           .select(F.get_json_object("value", "$.id").alias("osv_id"), F.col("value").alias("raw_json"),
                   F.lit(osv_manifest["retrieved_at_utc"]).alias("retrieved_at_utc")))
save(osv_raw, f"{CATALOG}.bronze.osv_records_raw")

csv_options = {"header": "true", "multiLine": "false", "escape": '"', "mode": "FAILFAST"}
registry_packages_raw = spark.read.options(**csv_options).csv(os.path.join(SECONDARY_DIR, "registry_packages.csv.gz"))
registry_versions_raw = spark.read.options(**csv_options).csv(os.path.join(SECONDARY_DIR, "registry_versions.csv.gz"))
save(registry_packages_raw, f"{CATALOG}.bronze.registry_packages_raw")
save(registry_versions_raw, f"{CATALOG}.bronze.registry_versions_raw")
timings["bronze_s"] = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2. Silver OSV tables
# MAGIC We parse only the fields defined by the [OSV schema](https://ossf.github.io/osv-schema/) that we need.
# MAGIC `database_specific` differs between advisory databases, so its two fields (`severity` label, `cwe_ids`) are read with
# MAGIC `get_json_object`, which returns NULL instead of failing when a database does not have them.
# MAGIC CVSS vectors are turned into 0-10 base scores with the `cvss` library (CVSS 3.x preferred, else 4.0).

# COMMAND ----------

started = time.perf_counter()
event_type = T.StructType([T.StructField(k, T.StringType()) for k in ["introduced", "fixed", "last_affected", "limit"]])
osv_schema = T.StructType([
    T.StructField("id", T.StringType()),
    T.StructField("published", T.StringType()),
    T.StructField("modified", T.StringType()),
    T.StructField("withdrawn", T.StringType()),
    T.StructField("aliases", T.ArrayType(T.StringType())),
    T.StructField("summary", T.StringType()),
    T.StructField("details", T.StringType()),
    T.StructField("severity", T.ArrayType(T.StructType([T.StructField("type", T.StringType()),
                                                         T.StructField("score", T.StringType())]))),
    T.StructField("affected", T.ArrayType(T.StructType([
        T.StructField("package", T.StructType([T.StructField("ecosystem", T.StringType()),
                                               T.StructField("name", T.StringType())])),
        T.StructField("versions", T.ArrayType(T.StringType())),
        T.StructField("ranges", T.ArrayType(T.StructType([T.StructField("type", T.StringType()),
                                                          T.StructField("events", T.ArrayType(event_type))]))),
    ]))),
    T.StructField("_source_archives", T.ArrayType(T.StringType())),
])

try:
    from cvss import CVSS3, CVSS4

    def cvss_base_score(vector):
        if not vector:
            return None
        try:
            return float(CVSS4(vector).base_score) if vector.startswith("CVSS:4") else float(CVSS3(vector).base_score)
        except Exception:
            return None
except ImportError:
    print("cvss library not installed: numeric OSV scores will be empty (labels still work)")

    def cvss_base_score(vector):
        return None

cvss_udf = F.udf(cvss_base_score, T.DoubleType())

parsed = spark.table(f"{CATALOG}.bronze.osv_records_raw").select(
    F.from_json("raw_json", osv_schema).alias("r"),
    F.get_json_object("raw_json", "$.database_specific.severity").alias("ghsa_severity_label"),
    F.from_json(F.get_json_object("raw_json", "$.database_specific.cwe_ids"), T.ArrayType(T.StringType())).alias("cwe_ids"),
)
osv_advisories = parsed.select(
    F.col("r.id").alias("osv_id"),
    F.to_timestamp("r.published").alias("published_at"),
    F.to_timestamp("r.modified").alias("modified_at"),
    F.to_timestamp("r.withdrawn").alias("withdrawn_at"),
    F.coalesce("r.aliases", F.array().cast("array<string>")).alias("aliases"),
    # try_element_at returns NULL for an empty array; element_at fails under ANSI mode (Databricks default).
    F.try_element_at(F.filter(F.coalesce("r.aliases", F.array().cast("array<string>")), lambda a: a.startswith("CVE-")),
                     F.lit(1)).alias("cve_alias"),
    F.col("r.summary").alias("summary"),
    F.length("r.details").alias("details_chars"),
    F.try_element_at(F.filter("r.severity", lambda s: s["type"] == "CVSS_V3"), F.lit(1))["score"].alias("cvss_v3_vector"),
    F.try_element_at(F.filter("r.severity", lambda s: s["type"] == "CVSS_V4"), F.lit(1))["score"].alias("cvss_v4_vector"),
    F.upper("ghsa_severity_label").alias("ghsa_severity_label"),
    F.coalesce("cwe_ids", F.array().cast("array<string>")).alias("cwe_ids"),
    F.array_distinct(F.transform("r.affected", lambda a: a["package"]["ecosystem"])).alias("affected_ecosystems"),
    F.size("r.affected").alias("affected_entries"),
    F.col("r._source_archives").alias("source_archives"),
).withColumn("osv_cvss_score", F.coalesce(cvss_udf("cvss_v3_vector"), cvss_udf("cvss_v4_vector"))) \
 .withColumn("osv_severity_band", F.when(F.col("osv_cvss_score").isNull(), None)
             .when(F.col("osv_cvss_score") == 0, "Zero").when(F.col("osv_cvss_score") < 4, "Low")
             .when(F.col("osv_cvss_score") < 7, "Medium").when(F.col("osv_cvss_score") < 9, "High").otherwise("Critical")) \
 .withColumn("cwe_primary", F.try_element_at("cwe_ids", F.lit(1)))
save(osv_advisories, f"{CATALOG}.silver.osv_advisories")

osv_affected = (
    parsed.select(F.col("r.id").alias("osv_id"), F.explode_outer("r.affected").alias("a"))
    .select(
        "osv_id",
        F.col("a.package.ecosystem").alias("osv_ecosystem"),
        F.col("a.package.name").alias("osv_package_name"),
        F.coalesce("a.versions", F.array().cast("array<string>")).alias("listed_versions"),
        F.array_distinct(F.filter(F.flatten(F.transform(F.coalesce("a.ranges", F.array()),
                                                        lambda rg: F.transform(rg["events"], lambda e: e["fixed"]))),
                                  lambda v: v.isNotNull())).alias("fixed_versions"),
    )
    .withColumn("package_manager", our_ecosystem(F.col("osv_ecosystem")))
    .withColumn("name_key", normalized_name(F.col("package_manager"), F.col("osv_package_name")))
)
save(osv_affected, f"{CATALOG}.silver.osv_affected")
timings["osv_silver_s"] = round(time.perf_counter() - started, 1)

osv_advisories = spark.table(f"{CATALOG}.silver.osv_advisories")
osv_affected = spark.table(f"{CATALOG}.silver.osv_affected")
SNAPSHOT = osv_advisories.agg(F.max("published_at")).first()[0]
print("Latest publication date among our matched advisories (used as the DiB-25 snapshot date):", SNAPSHOT)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Check every association against OSV
# MAGIC For each Silver row we ask OSV: does this advisory list this ecosystem and package as affected?
# MAGIC - `confirmed`: yes. If OSV also lists exact versions, `version_check` says whether this version is among them.
# MAGIC   If this version is the one OSV names as the **fix**, `version_check = is_the_fixed_version` and the row leaves the
# MAGIC   validated scope: a fixed version cannot be affected by the advisory it fixes.
# MAGIC - `package_not_listed`: the advisory exists in OSV but is about other packages. This is a wrong link in the export.
# MAGIC - `advisory_not_in_osv`: the advisory is not in the four OSV archives we downloaded, so we cannot check it.

# COMMAND ----------

started = time.perf_counter()
silver = spark.table(f"{CATALOG}.silver.associations").withColumn(
    "name_key", normalized_name(F.col("package_manager"), F.col("package_name")))
known_ids = osv_advisories.select(F.col("osv_id").alias("vuln_id")).withColumn("advisory_in_osv", F.lit(True))
affected_keys = (osv_affected.select(F.col("osv_id").alias("vuln_id"), "package_manager", "name_key", "listed_versions",
                                    "fixed_versions")
                 .groupBy("vuln_id", "package_manager", "name_key")
                 .agg(F.flatten(F.collect_list("listed_versions")).alias("listed_versions"),
                      F.flatten(F.collect_list("fixed_versions")).alias("osv_fixed_versions"))
                 .withColumn("package_listed", F.lit(True)))

validated = (
    silver.join(F.broadcast(known_ids), "vuln_id", "left")
    .join(affected_keys, ["vuln_id", "package_manager", "name_key"], "left")
    .withColumn("osv_status", F.when(F.col("advisory_in_osv").isNull(), "advisory_not_in_osv")
                .when(F.col("package_listed").isNull(), "package_not_listed").otherwise("confirmed"))
    # A version that OSV names as the *fix* cannot be affected by the same advisory. DiB-25 sometimes lists it anyway.
    .withColumn("version_check", F.when(F.col("osv_status") != "confirmed", None)
                .when(F.array_contains("osv_fixed_versions", F.col("version_name")), "is_the_fixed_version")
                .when(F.size("listed_versions") == 0, "ranges_only")
                .when(F.array_contains("listed_versions", F.col("version_name")), "version_listed")
                .otherwise("version_not_listed"))
    .withColumn("in_validated_scope", (F.col("record_type") == "vulnerability_advisory") & (F.col("osv_status") == "confirmed")
                & ~F.col("version_check").eqNullSafe("is_the_fixed_version"))
    .drop("advisory_in_osv", "package_listed", "listed_versions", "osv_fixed_versions")
)
save(validated, f"{CATALOG}.gold.associations_validated", partition_by="package_manager")
validated = spark.table(f"{CATALOG}.gold.associations_validated")
record_rows = validated.count()
assert record_rows == silver.count(), "The OSV check must not add or drop association rows"
print(f"Row count unchanged by the joins: {record_rows:,}")
timings["validate_s"] = round(time.perf_counter() - started, 1)

print("OSV check by ecosystem:")
display(validated.groupBy("package_manager", "record_type", "osv_status").agg(
    F.count(F.lit(1)).alias("rows"), F.countDistinct("vuln_id").alias("advisory_ids"),
    F.countDistinct("package_name").alias("packages")).orderBy("package_manager", "record_type", "osv_status"))

print("How the Silver name-based labels compare with the OSV check:")
display(validated.groupBy("ecosystem_link_check", "osv_status").count().orderBy("ecosystem_link_check", "osv_status"))

print("Version check for confirmed rows (is_the_fixed_version = DiB-25 lists the fixed release as affected):")
display(validated.filter("osv_status = 'confirmed'").groupBy("package_manager", "version_check").count()
        .orderBy("package_manager", "version_check"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. Enriched advisory table and the zero-score question
# MAGIC Phase 2 could not tell whether a recorded 0 meant "no score" or "score 0". OSV now tells us, for each zero-score advisory,
# MAGIC whether it is a malware report, has a CVSS vector, or has only a GitHub severity label.

# COMMAND ----------

row_status = (validated.groupBy("package_manager", "vuln_id")
              .agg(F.round(F.avg(F.col("osv_status").eqNullSafe("confirmed").cast("int")), 4).alias("share_rows_confirmed"),
                   F.max(F.col("osv_status").eqNullSafe("package_not_listed").cast("int")).alias("has_wrong_links")))
advisory_enriched = (
    spark.table(f"{CATALOG}.gold.advisory_profile")
    .join(osv_advisories.withColumnRenamed("osv_id", "vuln_id"), "vuln_id", "left")
    .join(row_status, ["package_manager", "vuln_id"], "left")
    .withColumn("in_osv", F.col("published_at").isNotNull() | F.col("modified_at").isNotNull())
    .withColumn("is_withdrawn", F.col("withdrawn_at").isNotNull())
    .withColumn("days_published_before_snapshot", F.datediff(F.lit(SNAPSHOT), F.col("published_at")))
    .withColumn("ghsa_high_or_critical", F.col("ghsa_severity_label").isin("HIGH", "CRITICAL"))
    .withColumn("zero_score_explanation",
                F.when(F.col("severity_score") != 0, None)
                .when(F.col("record_type") == "malicious_package_report", "malware report (no CVSS by design)")
                .when(~F.col("in_osv"), "not in OSV archives")
                .when(F.col("osv_cvss_score").isNotNull(), "OSV has a CVSS score")
                .when(F.col("ghsa_severity_label").isNotNull(), "OSV has only a severity label")
                .otherwise("no severity in OSV"))
)
save(advisory_enriched, f"{CATALOG}.gold.advisory_enriched")
advisory_enriched = spark.table(f"{CATALOG}.gold.advisory_enriched")

print("Why are scores zero? (ecosystem-advisory pairs with a recorded 0)")
display(advisory_enriched.filter("severity_score = 0").groupBy("package_manager", "zero_score_explanation").count()
        .orderBy("package_manager", F.desc("count")))

print("Do our recorded scores agree with OSV CVSS where both exist?")
display(advisory_enriched.filter("severity_score > 0 AND osv_cvss_score IS NOT NULL").agg(
    F.count(F.lit(1)).alias("pairs"),
    F.round(F.avg((F.abs(F.col("severity_score") - F.col("osv_cvss_score")) < 0.05).cast("int")) * 100, 2).alias("pct_equal"),
    F.round(F.corr("severity_score", "osv_cvss_score"), 3).alias("pearson_r")))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5. Registry release history (Silver) and package profile at the snapshot date
# MAGIC Registries are live, so we only use releases **on or before** the DiB-25 snapshot date when we describe packages "at the time".
# MAGIC - `releases_180d_before_snapshot`: releases in the six months before the snapshot (area 15 asks for six months of release data).
# MAGIC - `days_since_last_release`: from the last release before the snapshot to the snapshot. Over 730 days = no release for two years.
# MAGIC - `downloads` and `dependents`: usage today, from the registries that publish them (PyPI does not).

# COMMAND ----------

started = time.perf_counter()
registry_versions = (
    spark.table(f"{CATALOG}.bronze.registry_versions_raw")
    .withColumn("published_at", F.to_timestamp("published_at"))
    .withColumn("yanked_or_deprecated", F.col("yanked_or_deprecated") == "True")
    .withColumn("name_key", normalized_name(F.col("package_manager"), F.col("package_name")))
)
save(registry_versions, f"{CATALOG}.silver.registry_versions", partition_by="package_manager")
registry_packages = (
    spark.table(f"{CATALOG}.bronze.registry_packages_raw")
    .withColumn("found", F.col("found") == "True")
    .withColumn("downloads", F.col("downloads").cast("long"))
    .withColumn("recent_downloads", F.col("recent_downloads").cast("long"))
    .withColumn("dependents", F.col("dependents").cast("long"))
    .withColumn("package_deprecated", F.col("package_deprecated") == "True")
)
save(registry_packages, f"{CATALOG}.silver.registry_packages")
registry_versions = spark.table(f"{CATALOG}.silver.registry_versions")

snap = F.lit(SNAPSHOT).cast("timestamp")
activity = (registry_versions.filter(F.col("published_at") <= snap)
            .groupBy("package_manager", "package_name")
            .agg(F.count(F.lit(1)).alias("releases_before_snapshot"),
                 F.min("published_at").alias("first_release_at"),
                 F.max("published_at").alias("last_release_before_snapshot"),
                 F.sum(F.when(F.col("published_at") > snap - F.expr("INTERVAL 180 DAYS"), 1).otherwise(0))
                 .alias("releases_180d_before_snapshot"))
            .withColumn("days_since_last_release", F.datediff(snap, "last_release_before_snapshot"))
            .withColumn("package_age_days", F.datediff(snap, "first_release_at")))
after = (registry_versions.filter(F.col("published_at") > snap).groupBy("package_manager", "package_name")
         .agg(F.count(F.lit(1)).alias("releases_after_snapshot")))

package_enriched = (
    spark.table(f"{CATALOG}.gold.package_profile")
    .join(registry_packages.select("package_manager", "package_name", F.col("found").alias("registry_found"),
                                   "versions_listed", "latest_version", "package_deprecated", "downloads",
                                   "downloads_window", "recent_downloads", "dependents", "dependents_source"),
          ["package_manager", "package_name"], "left")
    .join(activity, ["package_manager", "package_name"], "left")
    .join(after, ["package_manager", "package_name"], "left")
    .fillna(0, ["releases_after_snapshot"])
    .withColumn("inactive_2y_at_snapshot", F.col("days_since_last_release") > 730)
    .withColumn("share_of_listed_versions_affected",
                F.when(F.col("releases_before_snapshot") > 0,
                       F.least(F.lit(1.0), F.col("affected_versions") / F.col("releases_before_snapshot"))))
)
save(package_enriched, f"{CATALOG}.gold.package_profile_enriched", partition_by="package_manager")
timings["registry_s"] = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6. Were fixes released before the advisory was published? (area 14)
# MAGIC For each confirmed advisory-package pair with an OSV `fixed` version, we look up when that fixed version was released and
# MAGIC compare it with the advisory's publication date. A negative gap means the fixed version came out **before** the public
# MAGIC warning, which is what coordinated disclosure aims for. We also count releases in the 30 and 180 days before publication.

# COMMAND ----------

started = time.perf_counter()
confirmed_pairs = (validated.filter("in_validated_scope").select("package_manager", "package_name", "name_key", "vuln_id")
                   .distinct())
fixes = (osv_affected.select(F.col("osv_id").alias("vuln_id"), "package_manager", "name_key",
                             F.explode("fixed_versions").alias("fixed_version")))
fix_dates = (fixes.join(registry_versions.select("package_manager", "name_key", F.col("version_name").alias("fixed_version"),
                                                 F.col("published_at").alias("fix_released_at")),
                        ["package_manager", "name_key", "fixed_version"], "left")
             .groupBy("vuln_id", "package_manager", "name_key")
             .agg(F.count(F.lit(1)).alias("fixed_versions_listed"),
                  F.min("fix_released_at").alias("first_fix_released_at")))
published = osv_advisories.select(F.col("osv_id").alias("vuln_id"), "published_at")
releases = registry_versions.select("package_manager", "name_key", F.col("published_at").alias("release_at"))
window_counts = (confirmed_pairs.join(published, "vuln_id").join(releases, ["package_manager", "name_key"], "left")
                 .groupBy("package_manager", "package_name", "name_key", "vuln_id", "published_at")
                 .agg(F.sum(F.when((F.col("release_at") <= F.col("published_at"))
                                   & (F.col("release_at") > F.col("published_at") - F.expr("INTERVAL 30 DAYS")), 1).otherwise(0))
                      .alias("releases_30d_before"),
                      F.sum(F.when((F.col("release_at") <= F.col("published_at"))
                                   & (F.col("release_at") > F.col("published_at") - F.expr("INTERVAL 180 DAYS")), 1).otherwise(0))
                      .alias("releases_180d_before"),
                      F.sum(F.when((F.col("release_at") > F.col("published_at"))
                                   & (F.col("release_at") <= F.col("published_at") + F.expr("INTERVAL 180 DAYS")), 1).otherwise(0))
                      .alias("releases_180d_after")))
fix_timing = (window_counts.join(fix_dates, ["vuln_id", "package_manager", "name_key"], "left")
              .withColumn("fix_gap_days", F.datediff("first_fix_released_at", "published_at"))
              .withColumn("fix_timing", F.when(F.col("fixed_versions_listed").isNull(), "no fixed version in OSV")
                          .when(F.col("first_fix_released_at").isNull(), "fixed version not found in registry")
                          # Old issues that GitHub added to its database years later (e.g. in 2022) are not early fixes.
                          .when(F.col("fix_gap_days") < -365, "fix over a year before (advisory added later)")
                          .when(F.col("fix_gap_days") < 0, "fix up to a year before advisory")
                          .when(F.col("fix_gap_days") <= 7, "fix within 7 days after")
                          .otherwise("fix more than 7 days after")))
save(fix_timing, f"{CATALOG}.gold.fix_release_timing")
display(spark.table(f"{CATALOG}.gold.fix_release_timing").groupBy("package_manager", "fix_timing").count()
        .orderBy("package_manager", "fix_timing"))
timings["fix_timing_s"] = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7. Match report, unmatched examples and the validated ecosystem summary

# COMMAND ----------

pairs = spark.table(f"{CATALOG}.gold.advisory_profile")
assoc_versions = validated.select("package_manager", "name_key", "version_name").distinct()
version_hits = assoc_versions.join(registry_versions.select("package_manager", "name_key", "version_name")
                                   .withColumn("hit", F.lit(1)).distinct(),
                                   ["package_manager", "name_key", "version_name"], "left")
match_rows = []
for r in (pairs.join(known_ids, "vuln_id", "left").groupBy("package_manager")
          .agg(F.count(F.lit(1)).alias("n"), F.sum(F.col("advisory_in_osv").isNotNull().cast("int")).alias("m"))).collect():
    match_rows.append(("OSV", "advisory IDs (ecosystem pairs)", r["package_manager"], r["n"], r["m"]))
for r in (validated.groupBy("package_manager")
          .agg(F.count(F.lit(1)).alias("n"), F.sum((F.col("osv_status") == "confirmed").cast("int")).alias("m"))).collect():
    match_rows.append(("OSV", "association rows confirmed", r["package_manager"], r["n"], r["m"]))
for r in (spark.table(f"{CATALOG}.silver.registry_packages").groupBy("package_manager")
          .agg(F.count(F.lit(1)).alias("n"), F.sum(F.col("found").cast("int")).alias("m"))).collect():
    match_rows.append(("Registry", "non-malware packages found", r["package_manager"], r["n"], r["m"]))
for r in (version_hits.groupBy("package_manager")
          .agg(F.count(F.lit(1)).alias("n"), F.sum(F.coalesce("hit", F.lit(0))).alias("m"))).collect():
    match_rows.append(("Registry", "affected versions with a release date", r["package_manager"], r["n"], r["m"]))
match_report = (spark.createDataFrame(match_rows, "source string, what string, package_manager string, total long, matched long")
                .withColumn("match_rate_pct", F.round(100 * F.col("matched") / F.col("total"), 2)))
save(match_report, f"{CATALOG}.gold.secondary_match_report")
display(spark.table(f"{CATALOG}.gold.secondary_match_report").orderBy("source", "what", "package_manager"))

print("Examples of advisories we could not find in OSV:")
display(pairs.join(known_ids, "vuln_id", "left").filter("advisory_in_osv IS NULL")
        .select("package_manager", "vuln_id", "example_package", "severity_score").orderBy("vuln_id").limit(15))

print("Examples of wrong links: the advisory exists in OSV but lists other packages:")
display(validated.filter("osv_status = 'package_not_listed'")
        .join(osv_affected.groupBy(F.col("osv_id").alias("vuln_id"))
              .agg(F.concat_ws(", ", F.collect_set(F.concat_ws(":", "osv_ecosystem", "osv_package_name"))).alias("osv_lists")),
              "vuln_id")
        .select("package_manager", "package_name", "version_name", "vuln_id", "osv_lists").orderBy("package_manager", "package_name")
        .limit(20))

validated_summary = (
    validated.filter("in_validated_scope").groupBy("package_manager")
    .agg(F.count(F.lit(1)).alias("associations"), F.countDistinct("package_key_hash").alias("packages"),
         F.countDistinct("version_key_hash").alias("versions"), F.countDistinct("vuln_id").alias("advisory_ids"),
         F.round(100 * F.avg((F.col("severity_score") >= 7).cast("int")), 2).alias("pct_high_critical_by_row"),
         F.round(100 * F.avg((F.col("severity_score") == 0).cast("int")), 2).alias("pct_zero_score_by_row"))
    .withColumn("scope", F.lit("validated_vulnerabilities")))
save(validated_summary, f"{CATALOG}.gold.ecosystem_summary_validated")
display(spark.table(f"{CATALOG}.gold.ecosystem_summary_validated").orderBy("package_manager"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 8. Send back

# COMMAND ----------

print("=== 04 Secondary data summary ===")
print("Snapshot date (latest OSV publication among our advisories):", SNAPSHOT)
for r in spark.table(f"{CATALOG}.gold.secondary_match_report").orderBy("source", "what", "package_manager").collect():
    print(f"  {r['source']:<9} {r['what']:<40} {r['package_manager']:<9} {r['matched']:>8,} / {r['total']:>8,} = {r['match_rate_pct']}%")
status = {r["osv_status"]: r["count"] for r in validated.groupBy("osv_status").count().collect()}
print("Association rows by OSV status:", status)
print("Timings (seconds):", timings)