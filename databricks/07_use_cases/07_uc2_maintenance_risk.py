# Databricks notebook source
# /// script
# [tool.databricks.environment]
# environment_version = "6"
# ///
# MAGIC %md
# MAGIC # 07 Use case 2: Which widely used vulnerable packages look unmaintained, and do releases warn us before advisories?
# MAGIC
# MAGIC **Question.** Among packages with confirmed vulnerabilities, which ones are used by many other projects but had stopped
# MAGIC releasing by the DiB-25 snapshot? Is the highest stable release at the snapshot still affected? Do package releases change before an
# MAGIC advisory is published, and are fixes usually out before the warning? Can we predict which packages get another advisory next year?
# MAGIC
# MAGIC **Why it matters.** A vulnerable package that is still maintained will usually get a fix. A vulnerable package that nobody
# MAGIC releases anymore, but that many projects depend on, is a supply-chain risk that only its users can remove (by replacing it or
# MAGIC pinning a fork). Release activity around advisories tells maintainers and users whether watching releases gives early warning.
# MAGIC
# MAGIC **Who would use it.**
# MAGIC - Engineering teams that choose dependencies and plan replacements ("which of our dependencies should we move away from?").
# MAGIC - Open-source funding and security programs that decide which packages need maintainer support.
# MAGIC - Package registry and security teams that watch for packages at risk.
# MAGIC
# MAGIC **Data.** Primary: `gold.associations_validated`, `gold.package_profile_enriched` (03, 04).
# MAGIC Secondary: registry release history and usage (`silver.registry_versions`, `silver.registry_packages`) and OSV fixed versions
# MAGIC (`gold.fix_release_timing`) from 04. Models: `gold.package_clusters`, `gold.cluster_profiles`, `gold.next_year_predictions`,
# MAGIC `gold.model_results` (05). AI: `gold.ai_package_notes` (06, optional).
# MAGIC
# MAGIC **Run order.** After 06. Read-only on earlier tables; writes `gold.uc2_*` tables only.

# COMMAND ----------

from pyspark.sql import Window
from pyspark.sql import functions as F

dbutils.widgets.text("catalog", "workspace", "Unity Catalog name")
CATALOG = dbutils.widgets.get("catalog").strip()
G = f"{CATALOG}.gold"


def save(df, name):
    df.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.{name}")
    print(f"Saved {G}.{name}: {spark.table(f'{G}.{name}').count():,} rows")
    return spark.table(f"{G}.{name}")


SNAPSHOT = spark.table(f"{CATALOG}.silver.osv_advisories").agg(F.max("published_at")).first()[0]
print("Snapshot date used for 'at the time' measures:", SNAPSHOT)
validated = spark.table(f"{G}.associations_validated")
confirmed = validated.filter("in_validated_scope")
pkg = (spark.table(f"{G}.package_profile_enriched")
       .join(confirmed.groupBy("package_manager", "package_name")
             .agg(F.countDistinct("version_key_hash").alias("confirmed_versions"),
                  F.countDistinct("vuln_id").alias("confirmed_advisories"),
                  F.max("severity_score").alias("confirmed_max_score")),
             ["package_manager", "package_name"], "inner"))
print("Packages with at least one confirmed vulnerability:", pkg.count())

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1. What registry data do we have for these packages?
# MAGIC Usage is measured differently per registry, so we only compare usage **within** an ecosystem:
# MAGIC - npm: packages that depend on it (`dependents`, npm search API) and downloads last month
# MAGIC - crates.io and RubyGems: reverse dependencies and all-time downloads
# MAGIC - PyPI: pypi.org publishes no usage numbers, so PyPI packages cannot be ranked by usage here (limitation)

# COMMAND ----------

coverage = (pkg.groupBy("package_manager")
            .agg(F.count(F.lit(1)).alias("packages"),
                 F.sum(F.col("registry_found").cast("int")).alias("found_in_registry"),
                 F.sum(F.col("dependents").isNotNull().cast("int")).alias("with_dependents"),
                 F.sum(F.col("downloads").isNotNull().cast("int")).alias("with_downloads"),
                 F.expr("percentile(releases_before_snapshot, 0.5)").alias("median_releases_before_snapshot"),
                 F.expr("percentile(days_since_last_release, 0.5)").alias("median_days_since_last_release"),
                 F.round(100 * F.avg(F.col("inactive_2y_at_snapshot").cast("int")), 2).alias("pct_inactive_2y"),
                 F.round(100 * F.avg(F.col("package_deprecated").cast("int")), 2).alias("pct_deprecated_now"))
            .orderBy("package_manager"))
coverage = save(coverage, "uc2_registry_coverage")
display(coverage)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2. Is the highest stable release at the snapshot still affected? (Phase 1 supporting question 2)
# MAGIC For every confirmed-vulnerable package we take the **highest stable version** its registry had released on or before the
# MAGIC snapshot date, and check whether that version appears among its confirmed vulnerable versions.
# MAGIC
# MAGIC We do not simply take the most recent upload. Projects also publish fixes for older version lines, so the most recent upload
# MAGIC can be an old line: npm `minimist` 0.2.4 came out on 2023-02-25, after 1.2.8, and a user who installs `minimist` gets 1.2.8.
# MAGIC "Highest" compares the first four numbers of the version (1.10.0 is higher than 1.9.0). "Stable" means only digits and dots
# MAGIC (plus PyPI `.post` releases). Pre-releases are used only when a package has no stable release. We do not skip versions
# MAGIC marked deprecated or yanked, because the registries show those flags as they are today, not as they were at the snapshot
# MAGIC (for example, a whole version line deprecated in 2025 would wrongly push us back to an older line).

# COMMAND ----------

def version_order_key(col):
    """First four numbers of a version, each padded to 10 digits, so that text order equals number order."""
    parts = []
    for i in range(1, 5):
        n = F.regexp_extract(col, r"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?", i)
        parts.append(F.lpad(F.when(n == "", F.lit("0")).otherwise(n), 10, "0"))
    return F.concat(*parts)

releases = spark.table(f"{CATALOG}.silver.registry_versions").filter(F.col("published_at") <= F.lit(SNAPSHOT))
latest = (releases
          .withColumn("is_stable", F.col("version_name").rlike(r"^[vV]?\d+(\.\d+)*(\.?post\d*)?$"))
          .withColumn("r", F.row_number().over(Window.partitionBy("package_manager", "package_name")
                                               .orderBy(F.col("is_stable").desc(),
                                                        F.desc(version_order_key(F.col("version_name"))),
                                                        F.desc("published_at"))))
          .filter("r = 1").select("package_manager", "package_name", F.col("version_name").alias("latest_version_at_snapshot"),
                                  F.col("published_at").alias("latest_release_at")))
affected_versions = confirmed.select("package_manager", "package_name", F.col("version_name").alias("latest_version_at_snapshot")) \
    .distinct().withColumn("latest_is_affected", F.lit(True))
latest_check = (pkg.select("package_manager", "package_name", "confirmed_versions", "inactive_2y_at_snapshot")
                .join(latest, ["package_manager", "package_name"], "inner")
                .join(affected_versions, ["package_manager", "package_name", "latest_version_at_snapshot"], "left")
                .fillna(False, ["latest_is_affected"]))
latest_check = save(latest_check, "uc2_latest_version_affected")
display(latest_check.groupBy("package_manager")
        .agg(F.count(F.lit(1)).alias("packages"), F.sum(F.col("latest_is_affected").cast("int")).alias("latest_affected"),
             F.round(100 * F.avg(F.col("latest_is_affected").cast("int")), 2).alias("pct_latest_affected"),
             F.round(100 * F.avg(F.when(F.col("inactive_2y_at_snapshot"), F.col("latest_is_affected").cast("int"))), 2)
             .alias("pct_latest_affected_if_inactive"))
        .orderBy("package_manager"))
print("Examples where the highest stable release at the snapshot is still affected:")
display(latest_check.filter("latest_is_affected").orderBy(F.desc("confirmed_versions")).limit(15))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Watchlist: widely used, vulnerable, and not maintained (area 13)
# MAGIC **Widely used** = in the top 25% of its ecosystem by dependents (or by downloads where dependents are missing).
# MAGIC **Not maintained at the snapshot** = no release in the two years before the snapshot, or marked deprecated by its registry.
# MAGIC **Small** = fewer than 20 releases before the snapshot (a rough sign of a small project; we have no maintainer counts).
# MAGIC
# MAGIC An unmaintained package is only a live risk if its users cannot upgrade away from the vulnerability. So the watchlist has two tiers:
# MAGIC - **Tier 1 (act now):** the highest stable release at the snapshot is still affected, or an advisory has no fixed version in OSV.
# MAGIC - **Tier 2 (plan a replacement):** a fixed release exists, but nobody has released anything for two years.

# COMMAND ----------

usage = F.coalesce(F.col("dependents").cast("double"), F.col("downloads").cast("double"))
w = Window.partitionBy("package_manager").orderBy(usage)
watch = (pkg.filter(usage.isNotNull())
         .withColumn("usage_value", usage)
         .withColumn("usage_measure", F.when(F.col("dependents").isNotNull(), F.col("dependents_source"))
                     .otherwise(F.col("downloads_window")))
         .withColumn("usage_percentile", F.round(F.percent_rank().over(w), 3))
         .withColumn("widely_used", F.col("usage_percentile") >= 0.75)
         .withColumn("not_maintained", F.coalesce("inactive_2y_at_snapshot", F.lit(False)) | F.coalesce("package_deprecated", F.lit(False)))
         .withColumn("small_project", F.col("releases_before_snapshot") < 20))
unfixed = (spark.table(f"{G}.fix_release_timing").filter("fix_timing = 'no fixed version in OSV'")
           .groupBy("package_manager", "package_name").agg(F.count(F.lit(1)).alias("advisories_without_fix")))
watchlist = (watch.filter("widely_used AND not_maintained")
             .join(latest_check.select("package_manager", "package_name", "latest_version_at_snapshot", "latest_is_affected"),
                   ["package_manager", "package_name"], "left")
             .join(unfixed, ["package_manager", "package_name"], "left").fillna(0, ["advisories_without_fix"])
             .withColumn("tier", F.when(F.coalesce("latest_is_affected", F.lit(False)) | (F.col("advisories_without_fix") > 0),
                                        "1 act now: no fixed release").otherwise("2 plan replacement: fixed but unmaintained"))
             .select("tier", "package_manager", "package_name", "usage_measure", "usage_value", "usage_percentile",
                     "confirmed_advisories", "confirmed_versions", "confirmed_max_score", "latest_version_at_snapshot",
                     "latest_is_affected", "advisories_without_fix", "releases_before_snapshot", "days_since_last_release",
                     "package_deprecated", "small_project", "releases_after_snapshot")
             .orderBy("tier", F.desc("confirmed_max_score"), F.desc("usage_value")))
watchlist = save(watchlist, "uc2_watchlist")
display(watchlist.limit(30))

print("Watchlist by tier:")
display(watchlist.groupBy("package_manager", "tier").count().orderBy("package_manager", "tier"))
print("How many confirmed-vulnerable packages fall in each group?")
display(watch.groupBy("package_manager", "widely_used", "not_maintained").count().orderBy("package_manager", "widely_used", "not_maintained"))
print("Did watchlist packages release again after the snapshot? (registries are live, so we can look)")
display(watchlist.groupBy("package_manager", (F.col("releases_after_snapshot") > 0).alias("released_after_snapshot")).count())

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. Do releases change before advisories are published? (areas 14 and 15)
# MAGIC For each confirmed advisory-package pair (04, `gold.fix_release_timing`):
# MAGIC - **Fix timing:** was the first fixed version (from OSV) released before, shortly after, or long after the advisory?
# MAGIC - **Release burst:** releases in the 30 days before the advisory, compared with the package's normal pace in the 180 days
# MAGIC   before it (`releases_180d_before / 6` per 30 days). A ratio above 1 means more releases than usual just before the warning.

# COMMAND ----------

timing = spark.table(f"{G}.fix_release_timing")
fix_summary = (timing.groupBy("package_manager", "fix_timing").count()
               .withColumn("pct", F.round(100 * F.col("count") / F.sum("count").over(Window.partitionBy("package_manager")), 2))
               .orderBy("package_manager", "fix_timing"))
fix_summary = save(fix_summary, "uc2_fix_timing_summary")
display(fix_summary)

burst = (timing.filter("releases_180d_before > 0")
         .withColumn("normal_per_30d", F.col("releases_180d_before") / 6.0)
         .withColumn("burst_ratio", F.col("releases_30d_before") / F.col("normal_per_30d"))
         .groupBy("package_manager")
         .agg(F.count(F.lit(1)).alias("pairs_with_recent_releases"),
              F.round(F.avg("releases_30d_before"), 2).alias("mean_releases_30d_before"),
              F.round(F.avg("normal_per_30d"), 2).alias("mean_normal_per_30d"),
              F.round(F.expr("percentile(burst_ratio, 0.5)"), 2).alias("median_burst_ratio"),
              F.round(100 * F.avg((F.col("burst_ratio") > 1).cast("int")), 2).alias("pct_above_normal"),
              F.round(F.expr("percentile(fix_gap_days, 0.5)"), 1).alias("median_fix_gap_days")))
burst = save(burst.orderBy("package_manager"), "uc2_release_burst")
display(burst)
print("Real examples: fixes released well before the public advisory")
display(timing.filter("fix_gap_days < -30").orderBy("fix_gap_days")
        .select("package_manager", "package_name", "vuln_id", "published_at", "first_fix_released_at", "fix_gap_days").limit(10))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5. Package groups from clustering (05, task B)
# MAGIC We name each cluster from its profile so the groups can be explained to a non-technical audience, then check how many watchlist
# MAGIC packages fall in each group.

# COMMAND ----------

profiles = spark.table(f"{G}.cluster_profiles")
display(profiles)
clusters = spark.table(f"{G}.package_clusters")
display(clusters.join(watchlist.select("package_manager", "package_name").withColumn("on_watchlist", F.lit(True)),
                      ["package_manager", "package_name"], "left").fillna(False, ["on_watchlist"])
        .groupBy("cluster").agg(F.count(F.lit(1)).alias("packages"), F.sum(F.col("on_watchlist").cast("int")).alias("watchlist"))
        .orderBy("cluster"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6. Which packages get another advisory next year? (05, task C)
# MAGIC Trained on what was known at 2023-12-31, tested on whether a confirmed advisory was published in 2024. We compare the best model
# MAGIC with the simple rule "more than one advisory so far", and look at precision in the top 20 (what a team with time to review
# MAGIC 20 packages would get).

# COMMAND ----------

results = spark.table(f"{G}.model_results").filter("task = 'C next-year'")
display(results.groupBy("model").pivot("metric").agg(F.round(F.first("value"), 3)).orderBy("model"))
nyp = spark.table(f"{G}.next_year_predictions")
top20 = nyp.orderBy(F.desc("p_next_year")).limit(20)
base20 = nyp.orderBy(F.desc("advisories_so_far"), "package_name").limit(20)
p_model = top20.agg(F.avg("label")).first()[0]
p_base = base20.agg(F.avg("label")).first()[0]
p_all = nyp.agg(F.avg("label")).first()[0]
print(f"Share with a 2024 advisory: top 20 by model {p_model:.2f} | top 20 by advisory count {p_base:.2f} | all test packages {p_all:.2f}")
display(top20)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7. Send back and findings

# COMMAND ----------

print("=== 07 Use case 2 summary ===")
for r in coverage.collect():
    print(f"  {r['package_manager']:<9} confirmed-vulnerable packages {r['packages']:>5,} | found {r['found_in_registry']:>5,} | "
          f"inactive 2y {r['pct_inactive_2y']}% | deprecated now "
          f"{'n/a (registry has no flag)' if r['pct_deprecated_now'] is None else str(r['pct_deprecated_now']) + '%'}")
print("Watchlist size by ecosystem and tier:",
      {(r["package_manager"], r["tier"][:1]): r["count"] for r in watchlist.groupBy("package_manager", "tier").count().collect()})
for r in watchlist.limit(10).collect():
    print(f"  tier {r['tier'][:1]} {r['package_manager']:<9} {r['package_name']:<26} {r['usage_measure']}={r['usage_value']:,.0f}  "
          f"advisories {r['confirmed_advisories']}  max score {r['confirmed_max_score']}  days since release {r['days_since_last_release']}")
for r in fix_summary.collect():
    print(f"  fix timing {r['package_manager']:<9} {r['fix_timing']:<40} {r['count']:>6,} ({r['pct']}%)")
for r in burst.collect():
    print(f"  release burst {r['package_manager']:<9} median ratio {r['median_burst_ratio']}  above normal {r['pct_above_normal']}%  "
          f"median fix gap {r['median_fix_gap_days']} days")
print(f"Next-year top-20 precision: model {p_model:.2f} vs advisory-count rule {p_base:.2f} vs base rate {p_all:.2f}")