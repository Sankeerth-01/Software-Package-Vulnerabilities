# Databricks notebook source
# /// script
# [tool.databricks.environment]
# environment_version = "6"
# ///
# MAGIC %md
# MAGIC # 03 Gold build: package, advisory and ecosystem tables
# MAGIC
# MAGIC **Purpose.** Build the curated tables that our analysis, models and dashboard read. Each table has one clear grain and key.
# MAGIC We first rebuild the Phase 2 numbers from Silver (reconciliation), then add the Phase 3 measures the feedback asked for:
# MAGIC burden shares (area 11), advisory-count distributions (area 12), uneven distributions with and without malware reports (area 10),
# MAGIC and real package examples (area 6).
# MAGIC
# MAGIC **Input.** `<catalog>.silver.associations` from `02_silver_clean`.
# MAGIC
# MAGIC **Outputs (all in `<catalog>.gold`).**
# MAGIC
# MAGIC | Table | Grain (key) | Used by |
# MAGIC | --- | --- | --- |
# MAGIC | `package_profile` | ecosystem + package | 04, 05, 07, 08 |
# MAGIC | `advisory_profile` | ecosystem + advisory ID | 04, 05, 06, 07 |
# MAGIC | `ecosystem_summary` | ecosystem + scope | 07, 08 |
# MAGIC | `burden_shares` | ecosystem + package | 07, 08 |
# MAGIC | `lorenz_points` | ecosystem + scope + point | 08 |
# MAGIC | `advisory_count_distribution` | ecosystem + scope + bucket | 07, 08 |
# MAGIC | `phase2_reconciliation` | check | README, slides |
# MAGIC
# MAGIC **Scopes.** `all_records` = everything in Silver (the Phase 2 view). `vulnerabilities_only` = without `MAL-` malware reports.
# MAGIC
# MAGIC **Run order.** After `02_silver_clean`. Gold tables are rebuilt each run.

# COMMAND ----------

import time

from pyspark.sql import Window
from pyspark.sql import functions as F

dbutils.widgets.text("catalog", "workspace", "Unity Catalog name")
CATALOG = dbutils.widgets.get("catalog").strip()
SILVER = f"{CATALOG}.silver.associations"
GOLD = f"{CATALOG}.gold"


def save(df, name, partition_by=None):
    writer = df.write.mode("overwrite").option("overwriteSchema", "true")
    if partition_by:
        writer = writer.partitionBy(partition_by)
    writer.saveAsTable(f"{GOLD}.{name}")
    print(f"Saved {GOLD}.{name}: {spark.table(f'{GOLD}.{name}').count():,} rows")


silver = spark.table(SILVER)
timings = {}
print("Reading", SILVER, f"({silver.count():,} rows)")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1. Advisory profile (grain: ecosystem + advisory ID)
# MAGIC One row per ecosystem-advisory pair (26,640 in Phase 2). An advisory ID can appear in two ecosystems, so the ecosystem is part of the key.
# MAGIC - `reach_versions`: distinct package versions the advisory is linked to (Phase 2 "advisory reach").
# MAGIC - `severity_score`: the advisory's recorded score. Phase 2 found one score per ecosystem-advisory pair, so max = min.
# MAGIC - `link_check`: the worst link label of its rows (mismatch > needs_osv_check > consistent).

# COMMAND ----------

started = time.perf_counter()
link_rank = F.when(F.col("ecosystem_link_check") == "mismatch", 3).when(
    F.col("ecosystem_link_check") == "needs_osv_check", 2).otherwise(1)

advisory_profile = (
    silver.withColumn("link_rank", link_rank)
    .groupBy("package_manager", "vuln_id")
    .agg(
        F.first("advisory_source").alias("advisory_source"),
        F.first("record_type").alias("record_type"),
        F.max("severity_score").alias("severity_score"),
        F.min("severity_score").alias("severity_score_min"),
        F.countDistinct("version_key_hash").alias("reach_versions"),
        F.countDistinct("package_key_hash").alias("reach_packages"),
        F.count(F.lit(1)).alias("association_rows"),
        F.max("link_rank").alias("link_rank"),
        F.min_by("vuln_description", "first_source_row").alias("vuln_description"),
        F.min_by("package_name", "first_source_row").alias("example_package"),
    )
    .withColumn("link_check", F.when(F.col("link_rank") == 3, "mismatch")
                .when(F.col("link_rank") == 2, "needs_osv_check").otherwise("consistent"))
    .drop("link_rank")
    .withColumn("severity_band", F.when(F.col("severity_score") == 0, "Zero recorded")
                .when(F.col("severity_score") < 4, "Low").when(F.col("severity_score") < 7, "Medium")
                .when(F.col("severity_score") < 9, "High").otherwise("Critical"))
    .withColumn("is_high_or_critical", F.col("severity_score") >= 7)
    .withColumn("description_chars", F.length("vuln_description"))
)
save(advisory_profile, "advisory_profile")
advisory_profile = spark.table(f"{GOLD}.advisory_profile")
print("Pairs whose rows carry different scores:", advisory_profile.filter("severity_score <> severity_score_min").count())

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2. Package profile (grain: ecosystem + package)
# MAGIC `affected_versions` is our Phase 2 burden measure: distinct observed vulnerable versions of the package.
# MAGIC We add advisory counts split by type, the highest score, how many of its advisories are high or critical, and whether it has a malware report.

# COMMAND ----------

package_profile = (
    silver.groupBy("package_manager", "package_name")
    .agg(
        F.first("package_key_hash").alias("package_key_hash"),
        F.count(F.lit(1)).alias("association_rows"),
        F.countDistinct("version_key_hash").alias("affected_versions"),
        F.countDistinct("vuln_id").alias("advisory_ids"),
        F.countDistinct(F.when(F.col("record_type") == "vulnerability_advisory", F.col("vuln_id"))).alias("vulnerability_advisory_ids"),
        F.countDistinct(F.when(F.col("record_type") == "malicious_package_report", F.col("vuln_id"))).alias("malware_report_ids"),
        F.countDistinct(F.when(F.col("severity_score") >= 7, F.col("vuln_id"))).alias("high_critical_advisory_ids"),
        F.max("severity_score").alias("max_severity"),
        F.round(F.avg("severity_score"), 3).alias("mean_association_severity"),
        F.round(F.avg(F.when(F.col("score_status") == "zero_recorded", 1).otherwise(0)), 4).alias("zero_score_share"),
        F.sum(F.when(F.col("ecosystem_link_check") == "mismatch", 1).otherwise(0)).alias("mismatch_rows"),
    )
    .withColumn("has_malware_report", F.col("malware_report_ids") > 0)
    .withColumn("only_malware", F.col("vulnerability_advisory_ids") == 0)
)
save(package_profile, "package_profile", partition_by="package_manager")
package_profile = spark.table(f"{GOLD}.package_profile")
timings["profiles_s"] = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Burden shares and concentration (areas 10 and 11)
# MAGIC For each package we compute its share of the observed burden **within its ecosystem** and **across all four ecosystems**, for two burden measures:
# MAGIC - `affected_versions` (the Phase 2 measure)
# MAGIC - `high_critical_rows`: associations with a recorded score of 7 or more (a severity-weighted view)
# MAGIC
# MAGIC Packages are ranked by burden inside each ecosystem. The top group is `ceil(1%)` and `ceil(10%)` of packages, the same rule as Phase 2.
# MAGIC The Gini coefficient summarises inequality in one number (0 = every package carries the same burden, 1 = one package carries all of it).

# COMMAND ----------

started = time.perf_counter()
high_rows = silver.filter(F.col("severity_score") >= 7).groupBy("package_manager", "package_name").agg(
    F.count(F.lit(1)).alias("high_critical_rows"))
vuln_only_versions = (silver.filter(F.col("record_type") == "vulnerability_advisory")
                      .groupBy("package_manager", "package_name")
                      .agg(F.countDistinct("version_key_hash").alias("affected_versions_vuln_only")))

base = (package_profile.select("package_manager", "package_name", "affected_versions", "advisory_ids",
                               "vulnerability_advisory_ids", "only_malware", "max_severity")
        .join(high_rows, ["package_manager", "package_name"], "left")
        .join(vuln_only_versions, ["package_manager", "package_name"], "left")
        .fillna(0, ["high_critical_rows", "affected_versions_vuln_only"]))

eco = Window.partitionBy("package_manager")
everything = Window.partitionBy()
ranked = Window.partitionBy("package_manager").orderBy(F.desc("affected_versions"), "package_name")
burden_shares = (
    base.withColumn("rank_in_ecosystem", F.row_number().over(ranked))
    .withColumn("packages_in_ecosystem", F.count(F.lit(1)).over(eco))
    .withColumn("share_of_ecosystem_versions", F.col("affected_versions") / F.sum("affected_versions").over(eco))
    .withColumn("share_of_all_versions", F.col("affected_versions") / F.sum("affected_versions").over(everything))
    .withColumn("share_of_ecosystem_high_critical",
                F.col("high_critical_rows") / F.greatest(F.sum("high_critical_rows").over(eco), F.lit(1)))
    .withColumn("share_of_all_high_critical",
                F.col("high_critical_rows") / F.sum("high_critical_rows").over(everything))
    .withColumn("cumulative_ecosystem_version_share",
                F.sum("share_of_ecosystem_versions").over(ranked.rowsBetween(Window.unboundedPreceding, 0)))
    .withColumn("in_top_1pct", F.col("rank_in_ecosystem") <= F.ceil(F.col("packages_in_ecosystem") * 0.01))
    .withColumn("in_top_10pct", F.col("rank_in_ecosystem") <= F.ceil(F.col("packages_in_ecosystem") * 0.10))
)
save(burden_shares, "burden_shares", partition_by="package_manager")
burden_shares = spark.table(f"{GOLD}.burden_shares")


def gini_and_lorenz(df, value_col, scope):
    """Gini per ecosystem plus 101 Lorenz points (packages sorted from smallest to largest burden)."""
    w_order = Window.partitionBy("package_manager").orderBy("v", "package_name")
    w_eco = Window.partitionBy("package_manager")
    ordered = (df.select("package_manager", "package_name", F.col(value_col).cast("double").alias("v"))
               .withColumn("i", F.row_number().over(w_order))
               .withColumn("n", F.count(F.lit(1)).over(w_eco))
               .withColumn("total", F.sum("v").over(w_eco))
               .withColumn("cum", F.sum("v").over(w_order.rowsBetween(Window.unboundedPreceding, 0))))
    gini = (ordered.groupBy("package_manager")
            .agg(((2 * F.sum(F.col("i") * F.col("v"))) / (F.first("n") * F.first("total"))
                  - (F.first("n") + 1) / F.first("n")).alias("gini"))
            .withColumn("scope", F.lit(scope)))
    points = (ordered.withColumn("package_share", F.col("i") / F.col("n"))
              .withColumn("burden_share", F.col("cum") / F.col("total"))
              .withColumn("point", F.ceil(F.col("package_share") * 100).cast("int"))
              .groupBy("package_manager", "point").agg(F.max("package_share").alias("package_share"),
                                                       F.max("burden_share").alias("burden_share"))
              .withColumn("scope", F.lit(scope)))
    return gini, points


gini_all, lorenz_all = gini_and_lorenz(base, "affected_versions", "all_records")
gini_vuln, lorenz_vuln = gini_and_lorenz(base.filter(~F.col("only_malware")), "affected_versions_vuln_only",
                                         "vulnerabilities_only")
save(lorenz_all.unionByName(lorenz_vuln), "lorenz_points")
timings["burden_s"] = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. Ecosystem summary with and without malware reports (area 10)
# MAGIC Same counts as Phase 2 Figure 1 and Table 3, now for two scopes, plus concentration and Gini.

# COMMAND ----------

started = time.perf_counter()


def ecosystem_summary(rows, scope, versions_col, package_filter):
    adv = advisory_profile if scope == "all_records" else advisory_profile.filter("record_type = 'vulnerability_advisory'")
    counts = rows.groupBy("package_manager").agg(
        F.count(F.lit(1)).alias("associations"),
        F.countDistinct("package_key_hash").alias("packages"),
        F.countDistinct("version_key_hash").alias("versions"),
        F.countDistinct("vuln_id").alias("advisory_ids"),
        F.round(100 * F.avg(F.when(F.col("severity_score") >= 7, 1).otherwise(0)), 2).alias("pct_high_critical_by_row"),
        F.round(100 * F.avg(F.when(F.col("severity_score") == 0, 1).otherwise(0)), 2).alias("pct_zero_score_by_row"),
    )
    by_advisory = adv.groupBy("package_manager").agg(
        F.round(100 * F.avg(F.col("is_high_or_critical").cast("int")), 2).alias("pct_high_critical_by_advisory"),
        F.expr("percentile(reach_versions, 0.5)").alias("median_advisory_reach"),
        F.max("reach_versions").alias("max_advisory_reach"),
    )
    bs = burden_shares.filter(package_filter)
    if scope == "vulnerabilities_only":
        bs = (bs.withColumn("rk", F.row_number().over(Window.partitionBy("package_manager")
                                                      .orderBy(F.desc(versions_col), "package_name")))
              .withColumn("n", F.count(F.lit(1)).over(Window.partitionBy("package_manager"))))
    else:
        bs = bs.withColumn("rk", F.col("rank_in_ecosystem")).withColumn("n", F.col("packages_in_ecosystem"))
    conc = bs.groupBy("package_manager").agg(
        F.expr(f"percentile({versions_col}, 0.5)").alias("median_versions_per_package"),
        F.max(versions_col).alias("max_versions_per_package"),
        F.first(F.ceil(F.col("n") * 0.01)).alias("top_1pct_packages"),
        F.round(100 * F.sum(F.when(F.col("rk") <= F.ceil(F.col("n") * 0.01), F.col(versions_col)).otherwise(0))
                / F.sum(versions_col), 2).alias("top_1pct_version_share_pct"),
        F.round(100 * F.sum(F.when(F.col("rk") <= F.ceil(F.col("n") * 0.10), F.col(versions_col)).otherwise(0))
                / F.sum(versions_col), 2).alias("top_10pct_version_share_pct"),
    )
    gini = (gini_all if scope == "all_records" else gini_vuln).select("package_manager", F.round("gini", 3).alias("gini"))
    return (counts.join(by_advisory, "package_manager").join(conc, "package_manager").join(gini, "package_manager")
            .withColumn("scope", F.lit(scope)))


summary = ecosystem_summary(silver, "all_records", "affected_versions", F.lit(True)).unionByName(
    ecosystem_summary(silver.filter("record_type = 'vulnerability_advisory'"), "vulnerabilities_only",
                      "affected_versions_vuln_only", ~F.col("only_malware")))
summary = summary.withColumn("share_of_all_associations_pct",
                             F.round(100 * F.col("associations") / F.sum("associations").over(Window.partitionBy("scope")), 2))
save(summary, "ecosystem_summary")
display(spark.table(f"{GOLD}.ecosystem_summary").orderBy("scope", "package_manager"))
timings["summary_s"] = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5. Advisory-count distribution (area 12)
# MAGIC How many packages have 1, 2, 3 to 5, ... advisories? Shown for both scopes so we can see how much of the "one advisory per package"
# MAGIC pattern in npm comes from malware reports.

# COMMAND ----------

bucket = (F.when(F.col("n_adv") == 1, "01: 1").when(F.col("n_adv") == 2, "02: 2").when(F.col("n_adv") <= 5, "03: 3-5")
          .when(F.col("n_adv") <= 10, "04: 6-10").when(F.col("n_adv") <= 20, "05: 11-20")
          .when(F.col("n_adv") <= 50, "06: 21-50").otherwise("07: 51+"))
dist_all = (package_profile.withColumn("n_adv", F.col("advisory_ids")).withColumn("bucket", bucket)
            .groupBy("package_manager", "bucket").agg(F.count(F.lit(1)).alias("packages"))
            .withColumn("scope", F.lit("all_records")))
dist_vuln = (package_profile.filter("vulnerability_advisory_ids > 0")
             .withColumn("n_adv", F.col("vulnerability_advisory_ids")).withColumn("bucket", bucket)
             .groupBy("package_manager", "bucket").agg(F.count(F.lit(1)).alias("packages"))
             .withColumn("scope", F.lit("vulnerabilities_only")))
distribution = dist_all.unionByName(dist_vuln).withColumn(
    "pct_of_packages", F.round(100 * F.col("packages") / F.sum("packages").over(Window.partitionBy("package_manager", "scope")), 2))
save(distribution, "advisory_count_distribution")
display(spark.table(f"{GOLD}.advisory_count_distribution").orderBy("scope", "package_manager", "bucket"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6. Reconcile Gold with Phase 2 (same source, different engine)
# MAGIC Gold must reproduce the Phase 2 DuckDB results before we trust any new metric. Percentages must match to 0.01 points,
# MAGIC Spearman correlations to 0.001.

# COMMAND ----------

PHASE2 = {
    "pypi": dict(associations=448_966, packages=1_148, versions=63_879, advisory_ids=6_815, top1=15.87, top10=51.82, rho=0.386),
    "npm": dict(associations=375_126, packages=15_052, versions=195_515, advisory_ids=16_847, top1=52.41, top10=91.36, rho=0.467),
    "rubygems": dict(associations=57_310, packages=1_233, versions=19_183, advisory_ids=1_961, top1=21.26, top10=74.27, rho=0.585),
    "cargo": dict(associations=2_735, packages=150, versions=707, advisory_ids=1_017, top1=12.02, top10=47.38, rho=0.241),
}
PHASE2_HIGH = {"npm": (44.24, 13.65), "pypi": (32.62, 30.24)}  # by row, by advisory


def spearman(df, x, y):
    """Spearman rho per ecosystem with average ranks for ties (same as Phase 2's exact method)."""
    out = df.select("package_manager", F.col(x).cast("double").alias("x"), F.col(y).cast("double").alias("y"))
    for c in ("x", "y"):
        w = Window.partitionBy("package_manager").orderBy(c)
        ties = Window.partitionBy("package_manager", c)
        out = out.withColumn(f"r{c}", F.rank().over(w) + (F.count(F.lit(1)).over(ties) - 1) / 2.0)
    return {r["package_manager"]: r["rho"] for r in out.groupBy("package_manager").agg(F.corr("rx", "ry").alias("rho")).collect()}


rho = spearman(package_profile, "affected_versions", "advisory_ids")
current = {r["package_manager"]: r for r in spark.table(f"{GOLD}.ecosystem_summary").filter("scope = 'all_records'").collect()}
recon = []
for eco_name, expected in PHASE2.items():
    row = current[eco_name]
    for field, observed in [("associations", row["associations"]), ("packages", row["packages"]),
                            ("versions", row["versions"]), ("advisory_ids", row["advisory_ids"])]:
        recon.append((eco_name, field, float(expected[field]), float(observed), expected[field] == observed))
    for field, observed in [("top1", row["top_1pct_version_share_pct"]), ("top10", row["top_10pct_version_share_pct"])]:
        recon.append((eco_name, field + "_share_pct", expected[field], float(observed), abs(expected[field] - observed) <= 0.01))
    recon.append((eco_name, "spearman_rho", expected["rho"], round(rho[eco_name], 3), abs(expected["rho"] - rho[eco_name]) <= 0.001))
for eco_name, (by_row, by_adv) in PHASE2_HIGH.items():
    row = current[eco_name]
    recon.append((eco_name, "pct_high_critical_by_row", by_row, float(row["pct_high_critical_by_row"]),
                  abs(by_row - row["pct_high_critical_by_row"]) <= 0.01))
    recon.append((eco_name, "pct_high_critical_by_advisory", by_adv, float(row["pct_high_critical_by_advisory"]),
                  abs(by_adv - row["pct_high_critical_by_advisory"]) <= 0.01))

reconciliation = spark.createDataFrame(recon, "ecosystem string, measure string, phase2 double, phase3 double, matches boolean")
save(reconciliation, "phase2_reconciliation")
print(f"Reconciliation: {reconciliation.filter('matches').count()} of {reconciliation.count()} measures match Phase 2")
display(reconciliation.filter("NOT matches"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7. Real package examples (area 6)
# MAGIC The packages behind the numbers: top burden packages per ecosystem with their advisories and highest score.

# COMMAND ----------

top_packages = (burden_shares.filter("rank_in_ecosystem <= 5")
                .select("package_manager", "rank_in_ecosystem", "package_name", "affected_versions", "advisory_ids",
                        "max_severity", F.round(100 * F.col("share_of_ecosystem_versions"), 2).alias("pct_of_ecosystem_versions"),
                        F.round(100 * F.col("share_of_all_versions"), 2).alias("pct_of_all_versions"))
                .orderBy("package_manager", "rank_in_ecosystem"))
display(top_packages)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 8. Send back

# COMMAND ----------

matched = reconciliation.filter("matches").count()
print("=== 03 Gold summary ===")
for name in ["advisory_profile", "package_profile", "burden_shares", "ecosystem_summary", "lorenz_points",
             "advisory_count_distribution", "phase2_reconciliation"]:
    print(f"{GOLD}.{name}: {spark.table(f'{GOLD}.{name}').count():,} rows")
print(f"Phase 2 reconciliation: {matched} of {reconciliation.count()} measures match")
print("Timings (seconds):", timings)