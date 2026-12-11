# Databricks notebook source
# /// script
# [tool.databricks.environment]
# environment_version = "2"
# ///
# MAGIC %md
# MAGIC # 01 Bronze ingest: DiB-25 vulnerability CSV
# MAGIC
# MAGIC **Purpose.** Bring the original DiB-25 CSV into Databricks without changing it, so every later stage starts from the same checked source.
# MAGIC
# MAGIC **Input.** `data.csv` from DiB-25 (Zenodo record 15432733, version 3, DOI 10.5281/zenodo.15432733), uploaded to the Unity Catalog volume `<catalog>.bronze.raw_files`.
# MAGIC Expected size 820,011,561 bytes, SHA256 `fd3aa9b14c366b9a3759a0e3c99741e0f665f10cc01abee25920a9ae5ed24445`, 911,279 records, 6 columns.
# MAGIC
# MAGIC **Outputs.**
# MAGIC - `<catalog>.bronze.associations_raw`: one row per CSV record, all six source columns kept as text, plus `source_row`, `_source_file` and `_ingested_at`.
# MAGIC - `<catalog>.bronze.ingest_log`: one row per run with the file size, hash, row count and check results.
# MAGIC
# MAGIC **Run order.** This is the first notebook. Run it top to bottom on serverless compute. Nothing earlier is needed except the uploaded file.

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1. Settings
# MAGIC Change the widgets at the top of the notebook only if our catalog is not called `workspace`.
# MAGIC `overwrite_bronze` stays `no` unless we deliberately want to rebuild the Bronze table.

# COMMAND ----------

import datetime
import hashlib
import os
import time

from pyspark.sql import Window
from pyspark.sql import functions as F
from pyspark.sql import types as T

IS_DATABRICKS = "DATABRICKS_RUNTIME_VERSION" in os.environ

dbutils.widgets.text("catalog", "workspace", "Unity Catalog name")
dbutils.widgets.text("source_file", "", "Path to data.csv (blank = default volume path)")
dbutils.widgets.dropdown("overwrite_bronze", "no", ["no", "yes"], "Replace existing Bronze table?")
dbutils.widgets.dropdown("verify_hash", "yes", ["yes", "no"], "Check SHA256 of the file?")

CATALOG = dbutils.widgets.get("catalog").strip()
SOURCE_FILE = dbutils.widgets.get("source_file").strip() or f"/Volumes/{CATALOG}/bronze/raw_files/data.csv"
OVERWRITE = dbutils.widgets.get("overwrite_bronze") == "yes"
VERIFY_HASH = dbutils.widgets.get("verify_hash") == "yes"

BRONZE_TABLE = f"{CATALOG}.bronze.associations_raw"
INGEST_LOG_TABLE = f"{CATALOG}.bronze.ingest_log"

SOURCE_COLUMNS = ["package_name", "package_manager", "version_name", "vuln_id", "vuln_impact", "vuln_description"]

# Values measured on the same file in Phase 2 (results/profiling.json). Bronze must match them exactly.
EXPECTED = {
    "bytes": 820_011_561,
    "sha256": "fd3aa9b14c366b9a3759a0e3c99741e0f665f10cc01abee25920a9ae5ed24445",
    "rows": 911_279,
    "ecosystem_rows": {"cargo": 2_735, "npm": 375_126, "pypi": 448_966, "rubygems": 84_452},
    "distinct": {"package_name": 17_153, "package_manager": 4, "version_name": 86_436,
                 "vuln_id": 24_586, "vuln_impact": 78, "vuln_description": 21_706},
}

checks = []  # every check we run is stored here and written to the ingest log


def record_check(name, expected, observed):
    passed = expected == observed
    checks.append({"check": name, "expected": str(expected), "observed": str(observed), "passed": passed})
    print(("PASS " if passed else "FAIL ") + f"{name}: expected {expected}, observed {observed}")
    return passed


print("Catalog:", CATALOG)
print("Source file:", SOURCE_FILE)
print("Bronze table:", BRONZE_TABLE)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2. Create the schemas and the upload volume
# MAGIC These commands only create things that do not exist yet. They never delete data.
# MAGIC
# MAGIC **Upload step (done once, by hand):** after this cell runs, open **Catalog** in the left sidebar,
# MAGIC go to `workspace` > `bronze` > **Volumes** > `raw_files`, click **Upload to this volume**, and pick our local `data.csv`.
# MAGIC The upload of about 820 MB can take several minutes. Then continue with the next cell.

# COMMAND ----------

for schema in ["bronze", "silver", "gold"]:
    spark.sql(f"CREATE SCHEMA IF NOT EXISTS {CATALOG}.{schema}")
    print("Schema ready:", f"{CATALOG}.{schema}")

if IS_DATABRICKS:
    spark.sql(f"CREATE VOLUME IF NOT EXISTS {CATALOG}.bronze.raw_files")
    print("Volume ready:", f"/Volumes/{CATALOG}/bronze/raw_files/")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Check the uploaded file before reading it
# MAGIC We confirm the file is the exact DiB-25 CSV from Phase 2: same size and same SHA256 hash.
# MAGIC Hashing reads the whole file once (about 820 MB), so this cell takes a little while.

# COMMAND ----------

if not os.path.exists(SOURCE_FILE):
    raise FileNotFoundError(
        f"{SOURCE_FILE} not found. Upload data.csv to the raw_files volume (see the step above) and run this cell again."
    )

file_bytes = os.path.getsize(SOURCE_FILE)
record_check("file size in bytes", EXPECTED["bytes"], file_bytes)

file_sha256 = None
if VERIFY_HASH:
    started = time.perf_counter()
    digest = hashlib.sha256()
    with open(SOURCE_FILE, "rb") as handle:
        for block in iter(lambda: handle.read(8 * 1024 * 1024), b""):
            digest.update(block)
    file_sha256 = digest.hexdigest()
    print(f"Hashed in {time.perf_counter() - started:.1f} s")
    if not record_check("file SHA256", EXPECTED["sha256"], file_sha256):
        raise ValueError("The uploaded file is not the Phase 2 source CSV. Stop here and re-upload the correct data.csv.")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. Read the CSV with an explicit all-text schema
# MAGIC - Every column is read as text so names like `@angular/core`, versions like `1.0.0-rc.5` and scores stay exactly as written.
# MAGIC - `multiLine` is on because some descriptions contain line breaks inside quotes.
# MAGIC - `FAILFAST` stops the read on any malformed record instead of silently dropping it.
# MAGIC - `enforceSchema = false` makes Spark check that the header names match our six expected columns.
# MAGIC - `source_row` numbers the records in file order (1 = first data row), so later stages can trace any row back to the CSV.

# COMMAND ----------

started = time.perf_counter()
source_schema = T.StructType([T.StructField(name, T.StringType(), True) for name in SOURCE_COLUMNS])

raw = (
    spark.read.format("csv")
    .schema(source_schema)
    .option("header", "true")
    .option("enforceSchema", "false")
    .option("multiLine", "true")
    .option("quote", '"')
    .option("escape", '"')
    .option("mode", "FAILFAST")
    .load(SOURCE_FILE)
)

bronze = (
    raw.withColumn("_read_order", F.monotonically_increasing_id())
    .withColumn("source_row", F.row_number().over(Window.orderBy("_read_order")))
    .withColumn("_source_file", F.lit(SOURCE_FILE))
    .withColumn("_ingested_at", F.current_timestamp())
    .drop("_read_order")
    .select("source_row", *SOURCE_COLUMNS, "_source_file", "_ingested_at")
)

table_exists = spark.catalog.tableExists(BRONZE_TABLE)
if table_exists and not OVERWRITE:
    print(f"{BRONZE_TABLE} already exists, so we keep it. Set overwrite_bronze = yes to rebuild it from the file.")
else:
    (bronze.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(BRONZE_TABLE))
    print(f"Wrote {BRONZE_TABLE} in {time.perf_counter() - started:.1f} s")

if IS_DATABRICKS:
    spark.sql(f"""COMMENT ON TABLE {BRONZE_TABLE} IS
      'Bronze: DiB-25 data.csv (Zenodo 15432733 v3) loaded unchanged, all columns as text. One row per CSV record.'""")
    column_notes = {
        "source_row": "Position of the record in data.csv, 1 = first data row",
        "package_name": "Package name exactly as in the CSV (case and scope kept, e.g. @angular/core)",
        "package_manager": "Ecosystem label from the CSV: npm, pypi, cargo or rubygems",
        "version_name": "Version text exactly as in the CSV (kept as text, never parsed as a number)",
        "vuln_id": "Advisory ID from OSV sources, e.g. GHSA-..., PYSEC-..., CVE-..., MAL-...",
        "vuln_impact": "Recorded severity score as text (CVSS-like 0 to 10; 0 is kept as recorded)",
        "vuln_description": "Advisory description text",
    }
    for column, note in column_notes.items():
        spark.sql(f"ALTER TABLE {BRONZE_TABLE} ALTER COLUMN {column} COMMENT '{note}'")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5. Confirm that Bronze matches the source
# MAGIC Row count, column names, rows per ecosystem and exact distinct counts must equal the Phase 2 profile of the same file.

# COMMAND ----------

bronze_table = spark.table(BRONZE_TABLE)

record_check("Bronze row count", EXPECTED["rows"], bronze_table.count())
record_check("source columns in order", SOURCE_COLUMNS, [c for c in bronze_table.columns if c in SOURCE_COLUMNS])

row_numbers = bronze_table.agg(F.min("source_row").alias("lo"), F.max("source_row").alias("hi"),
                               F.countDistinct("source_row").alias("n")).first()
record_check("source_row runs 1..N with no gaps", (1, EXPECTED["rows"], EXPECTED["rows"]),
             (row_numbers["lo"], row_numbers["hi"], row_numbers["n"]))

ecosystem_rows = {r["package_manager"]: r["count"] for r in bronze_table.groupBy("package_manager").count().collect()}
record_check("rows per ecosystem", EXPECTED["ecosystem_rows"], dict(sorted(ecosystem_rows.items())))

distinct_counts = bronze_table.agg(*[F.countDistinct(c).alias(c) for c in SOURCE_COLUMNS]).first().asDict()
for column in SOURCE_COLUMNS:
    record_check(f"distinct {column}", EXPECTED["distinct"][column], distinct_counts[column])

missing = bronze_table.agg(*[
    F.sum(F.when(F.col(c).isNull() | (F.trim(F.col(c)) == ""), 1).otherwise(0)).alias(c) for c in SOURCE_COLUMNS
]).first().asDict()
print("Null or blank values per column:", missing)

display(spark.createDataFrame(checks))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6. Example records and what each field means
# MAGIC One real row per ecosystem (the first one in the file). These are shown in our README and slides.
# MAGIC
# MAGIC | Field | Meaning |
# MAGIC | --- | --- |
# MAGIC | `package_name` | The package, named as its registry names it. The same name in two ecosystems is two different packages. |
# MAGIC | `package_manager` | Which ecosystem the package belongs to. |
# MAGIC | `version_name` | One released version of that package that the source marks as affected. |
# MAGIC | `vuln_id` | The advisory that affects this version. Its prefix tells us the advisory database (GHSA = GitHub, PYSEC = PyPI, MAL = malicious package report). |
# MAGIC | `vuln_impact` | The recorded severity score, 0 to 10. A 0 is kept as recorded; it does not prove the version is safe. |
# MAGIC | `vuln_description` | The advisory text. |

# COMMAND ----------

first_per_ecosystem = (
    bronze_table.withColumn("rank", F.row_number().over(Window.partitionBy("package_manager").orderBy("source_row")))
    .filter("rank = 1")
    .select("source_row", "package_manager", "package_name", "version_name", "vuln_id", "vuln_impact",
            F.substring("vuln_description", 1, 120).alias("description_start"))
    .orderBy("package_manager")
)
display(first_per_ecosystem)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7. Save the ingest log
# MAGIC One row per run, so we can show when Bronze was built and that every check passed.

# COMMAND ----------

log_row = [{
    "run_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    "source_file": SOURCE_FILE,
    "file_bytes": int(file_bytes),
    "file_sha256": file_sha256 or "not checked",
    "bronze_rows": int(bronze_table.count()),
    "checks_run": len(checks),
    "checks_passed": sum(1 for c in checks if c["passed"]),
    "spark_version": spark.version,
}]
spark.createDataFrame(log_row).write.mode("append").saveAsTable(INGEST_LOG_TABLE)
display(spark.table(INGEST_LOG_TABLE).orderBy(F.desc("run_at_utc")))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 8. Send back
# MAGIC Copy the printed summary below into our team chat: it has the table names, counts and check results, and no secrets.

# COMMAND ----------

failed = [c["check"] for c in checks if not c["passed"]]
print("=== 01 Bronze summary ===")
print("Bronze table:", BRONZE_TABLE)
print("File bytes:", file_bytes, "| SHA256 checked:", VERIFY_HASH)
print("Rows:", bronze_table.count())
print("Checks passed:", len(checks) - len(failed), "of", len(checks))
print("Failed checks:", failed or "none")