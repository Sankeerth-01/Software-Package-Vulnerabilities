# Databricks notebook source
# /// script
# [tool.databricks.environment]
# environment_version = "6"
# ///
# MAGIC %md
# MAGIC # 05 Modeling: severity triage, package groups and next-year advisories
# MAGIC
# MAGIC Three modeling tasks, each tied to a use case. Every task starts from a simple baseline, compares several Spark ML models
# MAGIC under the same split, and records what worked and what did not in `gold.model_results`.
# MAGIC
# MAGIC | Task | Use case | Question | Unit | Target |
# MAGIC | --- | --- | --- | --- | --- |
# MAGIC | A. Severity triage | 1 | Can the advisory text tell us if an advisory is high or critical, so zero-score advisories can be ranked? | ecosystem + advisory | recorded score >= 7 |
# MAGIC | B. Package groups | 2 | Which kinds of vulnerable packages exist (busy and patched vs. abandoned with many advisories)? | package | none (clustering) |
# MAGIC | C. Next-year advisories | 2 | Using only what was known at the end of 2023, which packages got a new advisory in 2024? | package | any confirmed advisory published in 2024 |
# MAGIC
# MAGIC **Leakage rules.** Task A: advisories that share a CVE alias stay in the same split, and OSV severity fields are never used as inputs.
# MAGIC Task C: every input is computed from data dated on or before 2023-12-31.
# MAGIC
# MAGIC **Inputs.** `gold.advisory_enriched`, `gold.associations_validated`, `gold.package_profile_enriched`, `silver.registry_versions`,
# MAGIC `silver.osv_advisories` (stages 03 and 04).
# MAGIC **Outputs.** `gold.model_results`, `gold.severity_predictions`, `gold.severity_test_predictions`, `gold.package_clusters`, `gold.cluster_profiles`,
# MAGIC `gold.next_year_predictions`. Runs are also logged to MLflow when it is available.

# COMMAND ----------

import math
import time

from pyspark.ml import Pipeline
from pyspark.ml.classification import GBTClassifier, LogisticRegression, NaiveBayes, RandomForestClassifier
from pyspark.ml.clustering import BisectingKMeans, KMeans
from pyspark.ml.evaluation import BinaryClassificationEvaluator, ClusteringEvaluator
from pyspark.ml.feature import (HashingTF, IDF, OneHotEncoder, RegexTokenizer, StandardScaler, StopWordsRemover,
                                StringIndexer, VectorAssembler)
from pyspark.ml.functions import vector_to_array
from pyspark.sql import Window
from pyspark.sql import functions as F

dbutils.widgets.text("catalog", "workspace", "Unity Catalog name")
CATALOG = dbutils.widgets.get("catalog").strip()
G = f"{CATALOG}.gold"
SEED = 587

try:
    import mlflow
    MLFLOW = True
except ImportError:
    MLFLOW = False
print("MLflow logging:", MLFLOW)

results = []  # rows for gold.model_results


def log_result(task, model, split, metrics, params=None, note=""):
    for metric, value in metrics.items():
        results.append((task, model, split, metric, float(value) if value is not None else None, str(params or {}), note))
    print(f"[{task}] {model:<28} {split:<14} " + "  ".join(f"{k}={v:.3f}" for k, v in metrics.items() if v is not None))
    if MLFLOW:
        with mlflow.start_run(run_name=f"{task} | {model} | {split}"):
            mlflow.log_params({"task": task, "model": model, "split": split, **(params or {})})
            mlflow.log_metrics({k: v for k, v in metrics.items() if v is not None})


def binary_metrics(pred, label="label"):
    """ROC-AUC and PR-AUC from probabilities; precision, recall, F1 for class 1, macro F1 and accuracy from predictions."""
    scored = pred.withColumn("p1", vector_to_array("probability")[1]) if "probability" in pred.columns else pred
    ev = BinaryClassificationEvaluator(labelCol=label, rawPredictionCol="p1")
    auc_roc = ev.setMetricName("areaUnderROC").evaluate(scored)
    auc_pr = ev.setMetricName("areaUnderPR").evaluate(scored)
    c = scored.groupBy(label, "prediction").count().collect()
    m = {(int(r[label]), int(r["prediction"])): r["count"] for r in c}
    tp, fp, fn, tn = m.get((1, 1), 0), m.get((0, 1), 0), m.get((1, 0), 0), m.get((0, 0), 0)
    p1 = tp / (tp + fp) if tp + fp else 0.0
    r1 = tp / (tp + fn) if tp + fn else 0.0
    f1_1 = 2 * p1 * r1 / (p1 + r1) if p1 + r1 else 0.0
    p0 = tn / (tn + fn) if tn + fn else 0.0
    r0 = tn / (tn + fp) if tn + fp else 0.0
    f1_0 = 2 * p0 * r0 / (p0 + r0) if p0 + r0 else 0.0
    return {"roc_auc": auc_roc, "pr_auc": auc_pr, "precision_1": p1, "recall_1": r1, "f1_1": f1_1,
            "macro_f1": (f1_0 + f1_1) / 2, "accuracy": (tp + tn) / max(tp + tn + fp + fn, 1)}

# COMMAND ----------

# MAGIC %md
# MAGIC ## Task A. Severity triage from advisory text (use case 1)
# MAGIC **Data.** Vulnerability advisories (not malware reports) with a recorded score above 0. One row per ecosystem-advisory pair.
# MAGIC **Target.** 1 if the recorded score is 7 or more (High or Critical), else 0.
# MAGIC **Inputs.** Description words (TF-IDF), ecosystem, advisory source, log reach (versions and packages), description length.
# MAGIC **Splits.**
# MAGIC - *Grouped random split:* 70% train, 10% validation (for tuning), 20% test, decided by a hash of the CVE alias (or the ID),
# MAGIC   so the same vulnerability under a GHSA and a PYSEC ID never sits on both sides.
# MAGIC - *Time split:* train on advisories published up to 2023-12-31, test on 2024 and later, to check that the model still works on newer advisories.

# COMMAND ----------

started = time.perf_counter()
adv = (spark.table(f"{G}.advisory_enriched")
       .filter("record_type = 'vulnerability_advisory'")
       .withColumn("group_key", F.coalesce("cve_alias", "vuln_id"))
       .withColumn("bucket", F.pmod(F.xxhash64("group_key"), F.lit(10)))
       .withColumn("log_reach_versions", F.log1p("reach_versions"))
       .withColumn("log_reach_packages", F.log1p("reach_packages"))
       .withColumn("log_description_chars", F.log1p(F.coalesce("description_chars", F.lit(0))))
       .withColumn("text", F.coalesce("vuln_description", F.lit(""))))
labeled = adv.filter("severity_score > 0").withColumn("label", (F.col("severity_score") >= 7).cast("double"))
unlabeled = adv.filter("severity_score = 0")

train = labeled.filter("bucket < 7")
valid = labeled.filter("bucket = 7")
test = labeled.filter("bucket >= 8")
time_train = labeled.filter(F.col("published_at") < "2024-01-01")
time_test = labeled.filter(F.col("published_at") >= "2024-01-01")

sizes = {name: (df.count(), df.filter("label = 1").count()) for name, df in
         [("train", train), ("validation", valid), ("test", test), ("time_train", time_train), ("time_test", time_test)]}
for name, (n, pos) in sizes.items():
    print(f"{name:<11} {n:>6,} advisories, {pos:>6,} high/critical ({100 * pos / max(n, 1):.1f}%)")
overlap = train.select("group_key").intersect(test.select("group_key")).count()
print("CVE/ID groups appearing in both train and test (must be 0):", overlap)
print("Zero-score vulnerability advisories to score later:", unlabeled.count())

text_stages = [RegexTokenizer(inputCol="text", outputCol="tokens", pattern=r"[^a-z0-9]+", toLowercase=True, minTokenLength=2),
               StopWordsRemover(inputCol="tokens", outputCol="words")]
cat_stages = [StringIndexer(inputCols=["package_manager", "advisory_source"], outputCols=["eco_idx", "src_idx"],
                            handleInvalid="keep"),
              OneHotEncoder(inputCols=["eco_idx", "src_idx"], outputCols=["eco_vec", "src_vec"], handleInvalid="keep")]
numeric = ["log_reach_versions", "log_reach_packages", "log_description_chars"]


def text_pipeline(model, num_features, use_idf=True, extra=True):
    stages = list(text_stages) + [HashingTF(inputCol="words", outputCol="tf", numFeatures=num_features)]
    text_col = "tf"
    if use_idf:
        stages.append(IDF(inputCol="tf", outputCol="tfidf", minDocFreq=3))
        text_col = "tfidf"
    inputs = [text_col]
    if extra:
        stages += cat_stages
        inputs += ["eco_vec", "src_vec"] + numeric
    stages += [VectorAssembler(inputCols=inputs, outputCol="features"), model]
    return Pipeline(stages=stages)

# COMMAND ----------

# MAGIC %md
# MAGIC ### A1. Baselines
# MAGIC - **Majority class:** always predict the more common class. Any useful model must beat its PR-AUC (= share of positives).
# MAGIC - **Keyword rule:** predict High/Critical when the text mentions code execution, injection, deserialization,
# MAGIC   authentication bypass or privilege escalation. This is what a person skimming advisories might do.

# COMMAND ----------

majority = 1.0 if sizes["train"][1] > sizes["train"][0] / 2 else 0.0
for split_name, df in [("test", test), ("time_test", time_test)]:
    pred = df.withColumn("prediction", F.lit(majority)).withColumn("p1", F.lit(majority))
    log_result("A severity", "baseline: majority class", split_name, binary_metrics(pred), {"predict": majority})

KEYWORDS = r"remote code execution|arbitrary code|code execution|command injection|sql injection|deserializ|" \
           r"authentication bypass|bypass authentication|privilege escalation|\brce\b"
for split_name, df in [("test", test), ("time_test", time_test)]:
    pred = (df.withColumn("hit", F.lower("text").rlike(KEYWORDS).cast("double"))
            .withColumn("prediction", F.col("hit")).withColumn("p1", F.col("hit")))
    log_result("A severity", "baseline: keyword rule", split_name, binary_metrics(pred))

# COMMAND ----------

# MAGIC %md
# MAGIC ### A2. Spark ML models, tuned on the validation split
# MAGIC We try a small grid for each model, keep the setting with the best validation PR-AUC (better than accuracy when classes are
# MAGIC unbalanced), then report it once on the untouched test split and on the time split.

# COMMAND ----------

candidates = {
    "logistic regression": [({"regParam": r, "elasticNetParam": a},
                             lambda r=r, a=a: text_pipeline(LogisticRegression(maxIter=100, regParam=r, elasticNetParam=a), 1 << 16))
                            for r in (0.001, 0.01, 0.1) for a in (0.0, 0.5)],
    "naive bayes (text only)": [({"smoothing": s}, lambda s=s: text_pipeline(NaiveBayes(smoothing=s, modelType="multinomial"),
                                                                             1 << 16, use_idf=False, extra=False))
                                for s in (0.5, 1.0)],
    "random forest": [({"numTrees": n, "maxDepth": d},
                       lambda n=n, d=d: text_pipeline(RandomForestClassifier(numTrees=n, maxDepth=d, seed=SEED), 1 << 12))
                      for n, d in ((100, 8), (100, 12))],
    "gradient-boosted trees": [({"maxIter": i, "maxDepth": d},
                                lambda i=i, d=d: text_pipeline(GBTClassifier(maxIter=i, maxDepth=d, seed=SEED), 1 << 12))
                               for i, d in ((40, 5),)],
}

best = {}
for name, grid in candidates.items():
    best_score, best_params, best_model = -1, None, None
    for params, build in grid:
        t0 = time.perf_counter()
        model = build().fit(train)
        pr_auc = binary_metrics(model.transform(valid))["pr_auc"]
        print(f"  {name:<26} {params} validation PR-AUC {pr_auc:.3f} ({time.perf_counter() - t0:.0f} s)")
        if pr_auc > best_score:
            best_score, best_params, best_model = pr_auc, params, model
    best[name] = (best_score, best_params, best_model)
    log_result("A severity", name, "validation", {"pr_auc": best_score}, best_params, "best setting on validation")
    log_result("A severity", name, "test", binary_metrics(best_model.transform(test)), best_params)
    time_model = [b for p, b in grid if p == best_params][0]().fit(time_train)
    log_result("A severity", name, "time_test", binary_metrics(time_model.transform(time_test)), best_params,
               "refit on advisories published before 2024")

chosen_name = max(best, key=lambda k: best[k][0])
print("Chosen model (best validation PR-AUC):", chosen_name, best[chosen_name][1])

# Keep the chosen model's test predictions so 06_ai_query can compare the LLM with it on exactly the same advisories.
(best[chosen_name][2].transform(test)
 .select("package_manager", "vuln_id", "label", F.round(vector_to_array("probability")[1], 4).alias("p_high_or_critical"),
         "prediction", F.lit(chosen_name).alias("model"))
 .write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.severity_test_predictions"))
timings_a = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ### A3. Does adding the description words help at all? (ablation)
# MAGIC Same logistic regression, but with only ecosystem, source and reach. If this does almost as well, the text adds little.

# COMMAND ----------

meta_only = Pipeline(stages=cat_stages + [VectorAssembler(inputCols=["eco_vec", "src_vec"] + numeric, outputCol="features"),
                                          LogisticRegression(maxIter=100, regParam=0.01)])
log_result("A severity", "logistic regression (no text)", "test", binary_metrics(meta_only.fit(train).transform(test)),
           {"regParam": 0.01}, "ablation: metadata only")

# COMMAND ----------

# MAGIC %md
# MAGIC ### A4. Score the zero-score advisories and check against OSV
# MAGIC The chosen model gives each zero-score advisory a probability of being High/Critical. Where OSV has a CVSS score or a GitHub
# MAGIC severity label for the same advisory, we can check those predictions against an independent answer.

# COMMAND ----------

chosen = best[chosen_name][2]
scored = (chosen.transform(unlabeled)
          .withColumn("p_high_or_critical", F.round(vector_to_array("probability")[1], 4))
          .withColumn("predicted_high_or_critical", F.col("prediction") == 1)
          .select("package_manager", "vuln_id", "advisory_source", "example_package", "reach_versions", "p_high_or_critical",
                  "predicted_high_or_critical", "osv_cvss_score", "ghsa_severity_label", "zero_score_explanation"))
scored.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.severity_predictions")
scored = spark.table(f"{G}.severity_predictions")
check = (scored.withColumn("osv_high", F.when(F.col("osv_cvss_score").isNotNull(), F.col("osv_cvss_score") >= 7)
                           .when(F.col("ghsa_severity_label").isNotNull(), F.col("ghsa_severity_label").isin("HIGH", "CRITICAL")))
         .filter(F.col("osv_high").isNotNull())
         .withColumn("label", F.col("osv_high").cast("double"))
         .withColumn("prediction", F.col("predicted_high_or_critical").cast("double"))
         .withColumn("p1", F.col("p_high_or_critical")))
print(f"Zero-score advisories with an OSV severity to check against: {check.count():,} of {scored.count():,}")
if check.count() > 0 and check.select("label").distinct().count() == 2:
    log_result("A severity", f"{chosen_name} on zero-score advisories", "osv_check", binary_metrics(check),
               best[chosen_name][1], "labels from OSV CVSS or GitHub severity, never seen in training")
display(scored.orderBy(F.desc("p_high_or_critical")).limit(20))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Task B. Package groups by burden and maintenance (use case 2)
# MAGIC **Data.** Packages that are not only malware reports and were found in their registry.
# MAGIC **Features (standardised):** log affected versions, log vulnerability advisories, highest score, share of advisories that are
# MAGIC high/critical, log releases before the snapshot, log days since the last release, log releases in the 180 days before the snapshot,
# MAGIC log package age, and share of listed versions that are affected.
# MAGIC **Attempts.** K-means with k = 3 to 8, bisecting k-means with the same k, and K-means on the primary-data features alone
# MAGIC (no registry data), to see what the secondary data adds. We compare silhouette scores (higher = clearer groups).

# COMMAND ----------

started = time.perf_counter()
pk = (spark.table(f"{G}.package_profile_enriched").filter("NOT only_malware AND registry_found")
      .filter("releases_before_snapshot IS NOT NULL")
      .withColumn("f_versions", F.log1p("affected_versions"))
      .withColumn("f_advisories", F.log1p("vulnerability_advisory_ids"))
      .withColumn("f_max_sev", F.coalesce("max_severity", F.lit(0.0)))
      .withColumn("f_high_share", F.col("high_critical_advisory_ids") / F.greatest("vulnerability_advisory_ids", F.lit(1)))
      .withColumn("f_releases", F.log1p("releases_before_snapshot"))
      .withColumn("f_days_since", F.log1p(F.greatest("days_since_last_release", F.lit(0))))
      .withColumn("f_recent", F.log1p("releases_180d_before_snapshot"))
      .withColumn("f_age", F.log1p(F.greatest("package_age_days", F.lit(0))))
      .withColumn("f_affected_share", F.coalesce("share_of_listed_versions_affected", F.lit(0.0))))
full_features = ["f_versions", "f_advisories", "f_max_sev", "f_high_share", "f_releases", "f_days_since", "f_recent",
                 "f_age", "f_affected_share"]
primary_features = ["f_versions", "f_advisories", "f_max_sev", "f_high_share"]
print("Packages in the clustering population:", pk.count())


def scaled(df, cols):
    assembled = VectorAssembler(inputCols=cols, outputCol="raw").transform(df)
    return StandardScaler(inputCol="raw", outputCol="features", withMean=True, withStd=True).fit(assembled).transform(assembled)


evaluator = ClusteringEvaluator(featuresCol="features", metricName="silhouette")
full = scaled(pk, full_features)
prim = scaled(pk, primary_features)

import numpy as np

from sklearn.cluster import BisectingKMeans as SklearnBisectingKMeans
from sklearn.metrics import silhouette_score

# Prepare the small clustering population locally
# for the Bisecting K-means comparison.
local_features = (
    pk.orderBy("package_manager", "package_name")
      .select(*full_features)
      .toPandas()
      .to_numpy(dtype=float)
)

if not np.isfinite(local_features).all():
    raise ValueError("Clustering features contain non-finite values.")

# Match Spark StandardScaler's sample standard deviation.
feature_means = local_features.mean(axis=0)
feature_stds = local_features.std(axis=0, ddof=1)
feature_stds[feature_stds == 0] = 1.0

local_scaled = (
    local_features - feature_means
) / feature_stds

print(
    "Using scikit-learn BisectingKMeans "
    "for Serverless compatibility."
)

sil = {}

for k in range(3, 9):

    # Model 1: Spark K-means using all features
    label = "k-means (all features)"

    model = KMeans(k=k, seed=SEED).fit(full)
    score = float(
        evaluator.evaluate(model.transform(full))
    )

    sil[(label, k)] = score

    log_result(
        "B clusters", label, f"k={k}",
        {"silhouette": score}, {"k": k}
    )

    del model

    # Model 2: Bisecting K-means using all features
    label = "bisecting k-means (all features)"

    local_model = SklearnBisectingKMeans(
        n_clusters=k,
        random_state=int(SEED) % (2**32),
        max_iter=20,
        bisecting_strategy="largest_cluster"
    )

    local_labels = local_model.fit_predict(local_scaled)

    # Match Spark's squared Euclidean silhouette metric.
    score = float(
        silhouette_score(
            local_scaled,
            local_labels,
            metric="sqeuclidean"
        )
    )

    sil[(label, k)] = score

    log_result(
        "B clusters", label, f"k={k}",
        {"silhouette": score}, {"k": k}
    )

    # Model 3: Spark K-means using primary features
    label = "k-means (primary data only)"

    model = KMeans(k=k, seed=SEED).fit(prim)
    score = float(
        evaluator.evaluate(model.transform(prim))
    )

    sil[(label, k)] = score

    log_result(
        "B clusters", label, f"k={k}",
        {"silhouette": score}, {"k": k}
    )

    del model


best_k = max(range(3, 9), key=lambda k: sil[("k-means (all features)", k)])
# Prefer a smaller k when it is within 0.02 of the best: fewer groups are easier to explain and act on.
for k in range(3, 9):
    if sil[("k-means (all features)", k)] >= sil[("k-means (all features)", best_k)] - 0.02:
        best_k = k
        break
print("Chosen k:", best_k)
km_model = KMeans(k=best_k, seed=SEED).fit(full)
clusters = km_model.transform(full).withColumnRenamed("prediction", "cluster")
keep = ["package_manager", "package_name", "cluster", "affected_versions", "vulnerability_advisory_ids", "max_severity",
        "high_critical_advisory_ids", "releases_before_snapshot", "days_since_last_release", "releases_180d_before_snapshot",
        "package_age_days", "share_of_listed_versions_affected", "downloads", "downloads_window", "dependents",
        "inactive_2y_at_snapshot", "package_deprecated"]
clusters.select(*keep).write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.package_clusters")
profiles = (spark.table(f"{G}.package_clusters").groupBy("cluster")
            .agg(F.count(F.lit(1)).alias("packages"),
                 F.expr("percentile(affected_versions, 0.5)").alias("median_affected_versions"),
                 F.expr("percentile(vulnerability_advisory_ids, 0.5)").alias("median_advisories"),
                 F.round(F.avg("max_severity"), 2).alias("mean_max_severity"),
                 F.expr("percentile(days_since_last_release, 0.5)").alias("median_days_since_last_release"),
                 F.expr("percentile(releases_180d_before_snapshot, 0.5)").alias("median_releases_180d"),
                 F.round(100 * F.avg(F.col("inactive_2y_at_snapshot").cast("int")), 1).alias("pct_inactive_2y"),
                 F.expr("percentile(dependents, 0.5)").alias("median_dependents"),
                 F.concat_ws(", ", F.slice(F.sort_array(F.collect_list(F.struct(F.col("affected_versions").cast("int"),
                                                                                    "package_name")), False), 1, 5)
                             .getField("package_name")).alias("example_packages"))
            .orderBy("cluster"))
profiles.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.cluster_profiles")
display(spark.table(f"{G}.cluster_profiles"))
timings_b = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## Task C. Which packages get a new advisory next year? (use case 2)
# MAGIC **Population.** Non-malware packages found in their registry that already had at least one confirmed advisory published
# MAGIC before 2024-01-01. (Our data only contains packages that are vulnerable at some point, so this is "which known-vulnerable
# MAGIC packages get another advisory", not "which packages are safe".)
# MAGIC **Target.** 1 if the package has a confirmed advisory published from 2024-01-01 to 2024-12-31.
# MAGIC **Features at 2023-12-31 only:** advisories so far, highest score so far, releases so far, releases in the last 180 days,
# MAGIC days since last release, package age, ecosystem.
# MAGIC **Split.** Grouped random 80/20 by package (each package appears once). Baseline: "more than one advisory so far".

# COMMAND ----------

started = time.perf_counter()
CUTOFF, END = "2024-01-01", "2025-01-01"
osv_pub = spark.table(f"{CATALOG}.silver.osv_advisories").select(F.col("osv_id").alias("vuln_id"), "published_at")
pairs = (spark.table(f"{G}.associations_validated").filter("in_validated_scope")
         .groupBy("package_manager", "package_name", "vuln_id").agg(F.max("severity_score").alias("score"))
         .join(osv_pub, "vuln_id"))
history = (pairs.filter(F.col("published_at") < CUTOFF).groupBy("package_manager", "package_name")
           .agg(F.count(F.lit(1)).alias("advisories_so_far"), F.max("score").alias("max_score_so_far"),
                F.datediff(F.lit(CUTOFF), F.max("published_at")).alias("days_since_last_advisory")))
future = (pairs.filter((F.col("published_at") >= CUTOFF) & (F.col("published_at") < END))
          .groupBy("package_manager", "package_name").agg(F.lit(1.0).alias("label")))
rel = (spark.table(f"{CATALOG}.silver.registry_versions").filter(F.col("published_at") < CUTOFF)
       .groupBy("package_manager", "package_name")
       .agg(F.count(F.lit(1)).alias("releases_so_far"),
            F.sum((F.col("published_at") >= F.date_sub(F.lit(CUTOFF), 180)).cast("int")).alias("releases_last_180d"),
            F.datediff(F.lit(CUTOFF), F.max("published_at")).alias("days_since_last_release"),
            F.datediff(F.lit(CUTOFF), F.min("published_at")).alias("age_days")))
nxt = (history.join(rel, ["package_manager", "package_name"], "inner")
       .join(future, ["package_manager", "package_name"], "left").fillna(0.0, ["label"])
       .withColumn("bucket", F.pmod(F.xxhash64("package_manager", "package_name"), F.lit(10))))
for c in ["advisories_so_far", "releases_so_far", "releases_last_180d", "days_since_last_release", "age_days",
          "days_since_last_advisory"]:
    nxt = nxt.withColumn(f"log_{c}", F.log1p(F.greatest(F.col(c), F.lit(0))))
n_train, n_test = nxt.filter("bucket < 8"), nxt.filter("bucket >= 8")
print("Population:", nxt.count(), "| positives:", nxt.filter("label = 1").count(),
      "| train", n_train.count(), "| test", n_test.count())

c_features = ["log_advisories_so_far", "max_score_so_far", "log_releases_so_far", "log_releases_last_180d",
              "log_days_since_last_release", "log_age_days", "log_days_since_last_advisory", "eco_vec"]
eco_stages = [StringIndexer(inputCol="package_manager", outputCol="eco_idx", handleInvalid="keep"),
              OneHotEncoder(inputCol="eco_idx", outputCol="eco_vec")]

base_pred = (n_test.withColumn("prediction", (F.col("advisories_so_far") > 1).cast("double"))
             .withColumn("p1", F.col("log_advisories_so_far")))
log_result("C next-year", "baseline: >1 advisory so far", "test", binary_metrics(base_pred))
for name, model in [("logistic regression", LogisticRegression(maxIter=100, regParam=0.01)),
                    ("random forest", RandomForestClassifier(numTrees=200, maxDepth=6, seed=SEED)),
                    ("gradient-boosted trees", GBTClassifier(maxIter=60, maxDepth=4, seed=SEED))]:
    pipe = Pipeline(stages=eco_stages + [VectorAssembler(inputCols=c_features, outputCol="features"), model]).fit(n_train)
    pred = pipe.transform(n_test)
    log_result("C next-year", name, "test", binary_metrics(pred))
    if name == "random forest":
        importances = pipe.stages[-1].featureImportances.toArray()
        names = c_features[:-1] + [f"ecosystem_{i}" for i in range(len(importances) - len(c_features) + 1)]
        print("Random forest feature importance:",
              sorted(zip(names, [round(float(x), 3) for x in importances]), key=lambda t: -t[1])[:8])
        (pred.select("package_manager", "package_name", "label", F.round(vector_to_array("probability")[1], 4).alias("p_next_year"),
                     "advisories_so_far", "releases_last_180d", "days_since_last_release")
         .write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.next_year_predictions"))
timings_c = round(time.perf_counter() - started, 1)

# COMMAND ----------

# MAGIC %md
# MAGIC ## Save all results and send back

# COMMAND ----------

(spark.createDataFrame(results, "task string, model string, split string, metric string, value double, params string, note string")
 .write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.model_results"))
mr = spark.table(f"{G}.model_results")
print("=== 05 Modeling summary ===")
print("Task A sizes:", sizes)
print("Task A chosen model:", chosen_name, best[chosen_name][1])
display(mr.filter("metric IN ('pr_auc', 'roc_auc', 'macro_f1') AND split IN ('test', 'time_test', 'osv_check')")
        .groupBy("task", "model", "split").pivot("metric").agg(F.round(F.first("value"), 3)).orderBy("task", "split", "model"))
print("Task B chosen k:", best_k, "| silhouette:", round(sil[("k-means (all features)", best_k)], 3))
print("Timings (seconds): A", timings_a, "| B", timings_b, "| C", timings_c)