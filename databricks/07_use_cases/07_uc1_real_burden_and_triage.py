# Databricks notebook source
# /// script
# [tool.databricks.environment]
# environment_version = "6"
# ///
# MAGIC %md
# MAGIC # 07 Use case 1: How much of the recorded vulnerability burden is real, and which unscored advisories need attention first?
# MAGIC
# MAGIC **Question.** In DiB-25, how much of each ecosystem's vulnerability burden comes from real, correctly linked vulnerability
# MAGIC advisories, and how much is noise (malware reports, advisories linked to the wrong package, duplicate rows)? After removing the
# MAGIC noise, where does the burden sit, and which advisories with no recorded score should a security team look at first?
# MAGIC
# MAGIC **Why it matters.** In Phase 2 we reported burden on all records. That mixed three different things: npm and RubyGems malware
# MAGIC reports (no CVSS score by design), advisories that the export linked to a package with the same name in another ecosystem, and
# MAGIC real vulnerabilities. Anyone who ranks packages or ecosystems by "number of vulnerable versions" from this kind of export gets a
# MAGIC distorted picture. Zero scores make it worse: a 0 looks like "harmless" but often means "not scored".
# MAGIC
# MAGIC **Who would use it.**
# MAGIC - A security or platform team that maintains an internal list of risky dependencies and has to decide what to review first.
# MAGIC - Builders of dependency scanners (software composition analysis tools) who import exports like DiB-25.
# MAGIC - Researchers who compare ecosystems and need to know which comparisons are fair.
# MAGIC
# MAGIC **Data.** Primary: `gold.associations_validated`, `gold.advisory_enriched`, `gold.burden_shares` (03 and 04).
# MAGIC Secondary: OSV advisory records (04). Models: `gold.severity_predictions`, `gold.severity_test_predictions` (05).
# MAGIC AI: `gold.ai_vuln_type` (06, optional: the notebook still runs without it).
# MAGIC
# MAGIC **Run order.** After 06. Read-only on earlier tables; writes `gold.uc1_*` tables only.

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


validated = spark.table(f"{G}.associations_validated")
adv = spark.table(f"{G}.advisory_enriched")
HAS_AI = spark.catalog.tableExists(f"{G}.ai_vuln_type")
print("AI vulnerability types available:", HAS_AI)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1. What is in each ecosystem's records?
# MAGIC Every Silver row (after exact-duplicate removal) gets one label:
# MAGIC - **malware report**: a `MAL-` record from the OpenSSF malicious packages list. It says the package itself is malicious.
# MAGIC - **confirmed vulnerability**: OSV lists this package in this ecosystem as affected by the advisory.
# MAGIC - **wrong link**: the advisory exists in OSV but is about other packages (usually a same-named package in another ecosystem).
# MAGIC - **fixed version listed as affected**: OSV confirms the package, but this version is the one that *fixes* the advisory.
# MAGIC - **not checkable**: the advisory is not in the four OSV archives we downloaded.

# COMMAND ----------

composition = (
    validated.withColumn("row_label",
                         F.when(F.col("record_type") == "malicious_package_report", "malware report")
                         .when(F.col("version_check") == "is_the_fixed_version", "fixed version listed as affected")
                         .when(F.col("osv_status") == "confirmed", "confirmed vulnerability")
                         .when(F.col("osv_status") == "package_not_listed", "wrong link")
                         .otherwise("not checkable"))
    .groupBy("package_manager", "row_label")
    .agg(F.count(F.lit(1)).alias("rows"), F.countDistinct("package_name").alias("packages"),
         F.countDistinct("vuln_id").alias("advisory_ids"))
    .withColumn("pct_of_ecosystem_rows",
                F.round(100 * F.col("rows") / F.sum("rows").over(Window.partitionBy("package_manager")), 2))
    .orderBy("package_manager", F.desc("rows"))
)
composition = save(composition, "uc1_record_composition")
display(composition)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2. Burden before and after removing the noise (areas 9, 10, 11)
# MAGIC We compare the Phase 2 view (all Silver rows) with the validated view (confirmed vulnerability advisories only) on the same
# MAGIC measures: packages, affected versions, the share held by the top 1% and top 10% of packages, the Gini coefficient, and the
# MAGIC share of rows that are high or critical.
# MAGIC

# COMMAND ----------

def burden_summary(df, view):
    per_pkg = df.groupBy("package_manager", "package_name").agg(
        F.countDistinct("version_key_hash").alias("v"),
        F.sum((F.col("severity_score") >= 7).cast("int")).alias("high_rows"),
        F.count(F.lit(1)).alias("rows"))
    w_desc = Window.partitionBy("package_manager").orderBy(F.desc("v"), "package_name")
    w_asc = Window.partitionBy("package_manager").orderBy("v", "package_name")
    w_eco = Window.partitionBy("package_manager")
    ranked = (per_pkg.withColumn("rank", F.row_number().over(w_desc)).withColumn("i", F.row_number().over(w_asc))
              .withColumn("n", F.count(F.lit(1)).over(w_eco)).withColumn("total", F.sum("v").over(w_eco)))
    return (ranked.groupBy("package_manager")
            .agg(F.first("n").alias("packages"), F.sum("v").alias("affected_versions"),
                 F.sum("rows").alias("rows"),
                 F.round(100 * F.sum(F.when(F.col("rank") <= F.ceil(F.col("n") * 0.01), F.col("v"))) / F.first("total"), 2)
                 .alias("top1pct_share"),
                 F.round(100 * F.sum(F.when(F.col("rank") <= F.ceil(F.col("n") * 0.10), F.col("v"))) / F.first("total"), 2)
                 .alias("top10pct_share"),
                 F.round(2 * F.sum(F.col("i") * F.col("v")) / (F.first("n") * F.first("total"))
                         - (F.first("n") + 1) / F.first("n"), 3).alias("gini"),
                 F.round(100 * F.sum("high_rows") / F.sum("rows"), 2).alias("pct_rows_high_critical"))
            .withColumn("view", F.lit(view)))


before_after = save(burden_summary(validated, "all records (Phase 2 view)")
                    .unionByName(burden_summary(validated.filter("in_validated_scope"), "confirmed vulnerabilities only"))
                    .orderBy("package_manager", "view"), "uc1_burden_before_after")
display(before_after)

eco_share = (validated.filter("in_validated_scope").groupBy("package_manager")
             .agg(F.countDistinct("version_key_hash").alias("affected_versions"),
                  F.sum((F.col("severity_score") >= 7).cast("int")).alias("high_critical_rows"))
             .withColumn("pct_of_all_affected_versions",
                         F.round(100 * F.col("affected_versions") / F.sum("affected_versions").over(Window.partitionBy()), 2))
             .withColumn("pct_of_all_high_critical_rows",
                         F.round(100 * F.col("high_critical_rows") / F.sum("high_critical_rows").over(Window.partitionBy()), 2)))
print("Share of the validated burden held by each ecosystem (area 11):")
display(eco_share.orderBy(F.desc("affected_versions")))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Real packages behind the numbers (areas 5, 6, 8)
# MAGIC The five packages with the most confirmed vulnerable versions in each ecosystem, with their advisories, and examples of rows
# MAGIC that were removed as noise.

# COMMAND ----------

top_packages = (
    validated.filter("in_validated_scope").groupBy("package_manager", "package_name")
    .agg(F.countDistinct("version_key_hash").alias("confirmed_versions"), F.countDistinct("vuln_id").alias("advisories"),
         F.max("severity_score").alias("max_score"),
         F.concat_ws(", ", F.slice(F.sort_array(F.collect_set("vuln_id")), 1, 4)).alias("example_advisories"))
    .withColumn("rank", F.row_number().over(Window.partitionBy("package_manager")
                                            .orderBy(F.desc("confirmed_versions"), "package_name")))
    .filter("rank <= 5").orderBy("package_manager", "rank"))
top_packages = save(top_packages, "uc1_top_packages_validated")
display(top_packages)

print("Removed as noise, with the reason (one example per ecosystem and reason):")
noise = (validated.filter("NOT in_validated_scope")
         .withColumn("reason", F.when(F.col("record_type") == "malicious_package_report", "malware report")
                     .when(F.col("version_check") == "is_the_fixed_version", "fixed version listed as affected")
                     .otherwise(F.col("osv_status")))
         .withColumn("r", F.row_number().over(Window.partitionBy("package_manager", "reason").orderBy("first_source_row")))
         .filter("r = 1")
         .select("package_manager", "reason", "package_name", "version_name", "vuln_id", "severity_score",
                 F.substring("vuln_description", 1, 90).alias("description_start")))
display(noise.orderBy("package_manager", "reason"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. What do the zero scores mean? (area 1)
# MAGIC Phase 2 could only say "a 0 is recorded". With OSV we can say why, advisory by advisory.

# COMMAND ----------

zero = save(adv.filter("severity_score = 0").groupBy("package_manager", "record_type", "zero_score_explanation")
            .agg(F.count(F.lit(1)).alias("advisories"))
            .withColumn("pct_of_ecosystem_zero_scores",
                        F.round(100 * F.col("advisories") / F.sum("advisories").over(Window.partitionBy("package_manager")), 2))
            .orderBy("package_manager", F.desc("advisories")), "uc1_zero_score_reasons")
display(zero)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5. Triage list: unscored advisories most likely to be High or Critical
# MAGIC The severity model from 05 reads the advisory text and gives each zero-score vulnerability advisory a probability of being
# MAGIC High/Critical. We rank confirmed advisories by that probability and by reach (how many versions they affect).
# MAGIC Where OSV has an independent severity (CVSS score or GitHub label) we show it, so the team can see how often the model agrees.

# COMMAND ----------

preds = spark.table(f"{G}.severity_predictions")
confirmed_ids = (validated.filter("in_validated_scope").select("package_manager", "vuln_id").distinct())
triage = (preds.join(confirmed_ids, ["package_manager", "vuln_id"], "inner")
          .withColumn("osv_says_high", F.when(F.col("osv_cvss_score").isNotNull(), F.col("osv_cvss_score") >= 7)
                      .when(F.col("ghsa_severity_label").isNotNull(), F.col("ghsa_severity_label").isin("HIGH", "CRITICAL")))
          .withColumn("priority_score", F.round(F.col("p_high_or_critical") * F.log1p("reach_versions"), 4)))
if HAS_AI:
    triage = triage.join(spark.table(f"{G}.ai_vuln_type").select("package_manager", "vuln_id", "ai_category", "attack_vector"),
                         ["package_manager", "vuln_id"], "left")
triage = save(triage.orderBy(F.desc("priority_score")), "uc1_triage_list")
display(triage.limit(25))

agree = (triage.filter("osv_says_high IS NOT NULL")
         .agg(F.count(F.lit(1)).alias("advisories_with_osv_severity"),
              F.round(100 * F.avg((F.col("predicted_high_or_critical") == F.col("osv_says_high")).cast("int")), 2)
              .alias("pct_model_agrees_with_osv"),
              F.round(100 * F.avg(F.col("osv_says_high").cast("int")), 2).alias("pct_osv_high"),
              F.round(100 * F.avg(F.when(F.col("predicted_high_or_critical"), F.col("osv_says_high").cast("int"))), 2)
              .alias("precision_of_predicted_high_pct")))
print("Model vs OSV on unscored advisories (the model never saw these labels):")
display(agree)

# The yes/no answer uses a 0.5 threshold. A triage team uses the ranking, so we also check the ranking:
# ROC-AUC, and how many of the top 100 by model probability OSV calls High/Critical, compared with the overall rate.
from pyspark.ml.evaluation import BinaryClassificationEvaluator
checkable = triage.filter("osv_says_high IS NOT NULL").withColumn("label", F.col("osv_says_high").cast("double"))
ranking_auc = BinaryClassificationEvaluator(labelCol="label", rawPredictionCol="p_high_or_critical",
                                            metricName="areaUnderROC").evaluate(checkable)
top100_high = checkable.orderBy(F.desc("p_high_or_critical"), "vuln_id").limit(100).agg(F.avg("label")).first()[0]
base_high = checkable.agg(F.avg("label")).first()[0]
print(f"Ranking check: ROC-AUC {ranking_auc:.3f} | OSV High/Critical in the model's top 100: {100 * top100_high:.0f}% "
      f"vs {100 * base_high:.0f}% overall")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6. What kinds of vulnerabilities make up the confirmed high and critical burden?
# MAGIC Uses the categories from `ai_query()` (06) when they exist, else the CWE-based reference categories from OSV.

# COMMAND ----------

if HAS_AI:
    ai_types = spark.table(f"{G}.ai_vuln_type")
    types = ai_types.select("package_manager", "vuln_id", F.col("ai_category").alias("category"))
    # A local dry run of 06 writes keyword-stub labels. They must never be reported as ai_query results.
    is_dry = ai_types.filter(F.col("prompt_version").contains("DRY_RUN")).limit(1).count() > 0
    source = "DRY RUN keyword stub (not an ai_query result)" if is_dry else "ai_query category"
    print("Category source:", source)
else:
    # Same CWE-to-category table as 06_ai_query, so both sources use one set of categories.
    groups = {
        "Cross-site scripting (XSS)": ["CWE-79", "CWE-80", "CWE-83", "CWE-87"],
        "Injection (SQL, command, code, template)": ["CWE-74", "CWE-77", "CWE-78", "CWE-89", "CWE-90", "CWE-91", "CWE-94",
                                                     "CWE-95", "CWE-917", "CWE-1336", "CWE-943"],
        "Path traversal or file access": ["CWE-22", "CWE-23", "CWE-24", "CWE-29", "CWE-35", "CWE-36", "CWE-59", "CWE-73", "CWE-434"],
        "Denial of service (including ReDoS)": ["CWE-400", "CWE-1333", "CWE-770", "CWE-674", "CWE-835", "CWE-834", "CWE-407",
                                                "CWE-409", "CWE-1050", "CWE-776"],
        "Prototype pollution": ["CWE-1321", "CWE-915"],
        "Unsafe deserialization": ["CWE-502"],
        "Authentication or authorization flaw": ["CWE-287", "CWE-285", "CWE-862", "CWE-863", "CWE-284", "CWE-306", "CWE-639",
                                                 "CWE-269", "CWE-290", "CWE-307", "CWE-288", "CWE-1390"],
        "Request forgery (CSRF or SSRF)": ["CWE-352", "CWE-918"],
        "Information exposure": ["CWE-200", "CWE-201", "CWE-209", "CWE-532", "CWE-359", "CWE-312", "CWE-319", "CWE-538", "CWE-522"],
        "Memory safety": ["CWE-119", "CWE-120", "CWE-122", "CWE-125", "CWE-787", "CWE-416", "CWE-476", "CWE-190", "CWE-191",
                          "CWE-401", "CWE-415", "CWE-129", "CWE-131"],
        "Malicious package": ["CWE-506", "CWE-912"],
    }
    cwe_map = spark.createDataFrame([(c, g) for g, cs in groups.items() for c in cs], "cwe string, category string")
    # An advisory can list several CWEs: take the first one that maps to a category.
    first_mapped = (adv.select("package_manager", "vuln_id", F.posexplode("cwe_ids").alias("pos", "cwe"))
                    .join(cwe_map, "cwe")
                    .withColumn("r", F.row_number().over(Window.partitionBy("package_manager", "vuln_id").orderBy("pos")))
                    .filter("r = 1").select("package_manager", "vuln_id", "category"))
    types = (adv.select("package_manager", "vuln_id", F.size("cwe_ids").alias("n_cwe"))
             .join(first_mapped, ["package_manager", "vuln_id"], "left")
             .select("package_manager", "vuln_id",
                     F.coalesce("category", F.when(F.col("n_cwe") > 0, "Other"), F.lit("No CWE in OSV")).alias("category")))
    source = "OSV CWE mapping"
by_type = (validated.filter("in_validated_scope AND severity_score >= 7").select("package_manager", "vuln_id").distinct()
           .join(types, ["package_manager", "vuln_id"], "left").fillna({"category": "unlabelled"})
           .groupBy("package_manager", "category").agg(F.count(F.lit(1)).alias("high_critical_advisories"))
           .withColumn("pct", F.round(100 * F.col("high_critical_advisories")
                                      / F.sum("high_critical_advisories").over(Window.partitionBy("package_manager")), 2))
           .withColumn("category_source", F.lit(source)))
by_type = save(by_type.orderBy("package_manager", F.desc("high_critical_advisories")), "uc1_high_critical_by_type")
display(by_type)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7. Send back and findings
# MAGIC The printout below is what we paste into the use case README and the slides. Findings must be written from these numbers.

# COMMAND ----------

print("=== 07 Use case 1 summary ===")
for r in composition.orderBy("package_manager", F.desc("rows")).collect():
    print(f"  {r['package_manager']:<9} {r['row_label']:<24} {r['rows']:>8,} rows ({r['pct_of_ecosystem_rows']}%)  "
          f"{r['packages']:,} packages")
print("Burden before vs after:")
for r in before_after.orderBy("package_manager", "view").collect():
    print(f"  {r['package_manager']:<9} {r['view']:<31} packages {r['packages']:>6,}  versions {r['affected_versions']:>8,}  "
          f"top1% {r['top1pct_share']}%  gini {r['gini']}  high/critical rows {r['pct_rows_high_critical']}%")
a = agree.first()
print("Unscored confirmed advisories ranked:", triage.count(), "| with OSV severity:", a["advisories_with_osv_severity"],
      "| model agrees with OSV:", a["pct_model_agrees_with_osv"], "%", f"| ranking ROC-AUC {ranking_auc:.3f}",
      f"| top-100 OSV high {100 * top100_high:.0f}% vs {100 * base_high:.0f}% overall")
print("Top 5 of the triage list:")
for r in triage.limit(5).collect():
    print(f"  {r['package_manager']:<9} {r['vuln_id']:<22} {r['example_package']:<28} p={r['p_high_or_critical']}  "
          f"reach={r['reach_versions']}  OSV high={r['osv_says_high']}")