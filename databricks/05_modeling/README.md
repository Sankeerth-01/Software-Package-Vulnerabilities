# 05 Modeling: severity triage, package groups and next-year advisories

> **Status: run in our Databricks workspace.** We ran this notebook on Databricks Free Edition (Serverless). The detailed numbers in "Local test results" come from our local PySpark test before the Databricks run. The Databricks test-set results for task A are in "Results from our Databricks run" at the end; they match the local test except the random forest, which moved from 0.849 to 0.855.

## What this stage does

It runs three modeling tasks. Each one serves a use case, starts from a baseline, and compares several Spark ML models under the same split.

| Task | Use case | Question | Unit | Target | Models tried |
| --- | --- | --- | --- | --- | --- |
| A. Severity triage | 1 | Can the advisory text tell us whether an advisory is High/Critical, so the 4,380 zero-score advisories can be ranked? | ecosystem + advisory | recorded score ≥ 7 | majority class, keyword rule, logistic regression (6 settings), naive Bayes (2), random forest (2), gradient-boosted trees, logistic regression without text |
| B. Package groups | 2 | What kinds of vulnerable packages exist, e.g. busy and patched vs abandoned? | package | none (clustering) | k-means and bisecting k-means, k = 3 to 8, with and without registry features |
| C. Next-year advisories | 2 | Using only what was known at the end of 2023, which packages got a new confirmed advisory in 2024? | package | any confirmed advisory published in 2024 | rule "more than one advisory so far", logistic regression, random forest, gradient-boosted trees |

## Why these models

- **Task A.** A triage team needs a ranked list, so we pick the model by validation **PR-AUC**. It measures how well the true High/Critical advisories rise to the top, and it handles our 58/42 class balance better than accuracy does.
  - Text is turned into TF-IDF features.
  - Logistic regression and naive Bayes are standard text classifiers.
  - Random forest and gradient-boosted trees can mix the text with ecosystem, advisory source and reach.
- **Task B.** K-means is simple and easy to explain. Bisecting k-means is a second clustering method to compare against. Running with and without registry features shows what the secondary data adds.
- **Task C.** This is a forecasting check. Each input is computed from data up to 2023-12-31, and the label comes only from 2024.

## Leakage controls

- **Task A, grouped split.** The 70/10/20 split is decided by a hash of the CVE alias, or of the advisory ID if there is no CVE. This keeps the same vulnerability, published under a GHSA ID and a PYSEC ID, on one side only. The notebook checks that 0 groups appear in both train and test, and the local run found 0.
- **Task A, time split.** We also train on advisories published before 2024 and test on 2024 and later.
- **Task A, no OSV scores as inputs.** OSV CVSS scores and GitHub labels are never inputs. They are used only to *check* predictions on zero-score advisories.
- **Task C.** Every feature is computed from advisories and releases dated before 2024-01-01.

## Inputs and outputs

**Inputs:**

- `gold.advisory_enriched`, `gold.associations_validated`, `gold.package_profile_enriched` (stage 04)
- `silver.registry_versions`, `silver.osv_advisories` (stage 04)

**Outputs:**

| Table | Contents |
| --- | --- |
| `gold.model_results` | Every model, split and metric, with settings and notes |
| `gold.severity_test_predictions` | The chosen model's test predictions, which stage 06 compares with the LLM on the same rows |
| `gold.severity_predictions` | P(High/Critical) for each zero-score vulnerability advisory, with OSV's severity where it exists |
| `gold.package_clusters`, `gold.cluster_profiles` | Cluster per package and a profile per cluster |
| `gold.next_year_predictions` | Random forest probability of a 2024 advisory for each test package |

MLflow logs each run when it is available (it is on Databricks).

## Local test results (before the Databricks run)

The local run took 234 seconds on 4 local cores. Log: [`tests_local/evidence/local_test_05_modeling_2026-12-06.log`](../../tests_local/evidence/local_test_05_modeling_2026-12-06.log).

### Task A: severity triage

Split sizes, as advisories (of which High/Critical):

| Split | Advisories | High/Critical |
| --- | --- | --- |
| train | 6,412 | 3,575 |
| validation | 839 | 501 |
| test | 1,833 | 1,071 |
| time train (before 2024) | 6,870 | 3,944 |
| time test (2024 on) | 1,628 | 841 |

| Model (best setting on validation) | Test PR-AUC | Test ROC-AUC | Test macro F1 | Time-test PR-AUC |
| --- | --- | --- | --- | --- |
| Baseline: majority class | 0.584 | 0.500 | 0.369 | 0.517 |
| Baseline: keyword rule | 0.764* | 0.593 | 0.498 | 0.703* |
| Logistic regression (regParam 0.01, elastic net 0.5) | 0.825 | 0.795 | 0.727 | 0.649 |
| Naive Bayes, text only (smoothing 0.5) | 0.774 | 0.739 | 0.678 | 0.588 |
| **Random forest (100 trees, depth 12), chosen** | **0.849** | 0.790 | 0.654 | 0.700 |
| Gradient-boosted trees (40 iterations, depth 5) | 0.840 | 0.812 | 0.728 | 0.704 |
| Logistic regression without text (ablation) | 0.671 | 0.612 | 0.559 | n/a |

\* The keyword rule gives only 0 or 1, so its PR curve has just two points and the PR-AUC is too high. Compare it on macro F1 and ROC-AUC, where every model beats it.

**What this means:**

- The description text carries real signal about severity. Removing it drops test PR-AUC from 0.825 to 0.671.
- Random forest ranks best: it was chosen on validation (0.852) and gives the best test PR-AUC (0.849).
- Gradient-boosted trees and logistic regression give better macro F1 at the default 0.5 threshold. Random forest predicts "High" too often there: recall 0.90, precision 0.68.
- All models lose quality on 2024+ advisories (time test). Newer advisories are written differently and are less often High/Critical: 51.7% vs 57.4% before 2024. The model needs retraining over time.
- **Check on zero-score advisories.** 1,307 of the 4,380 zero-score advisories have an independent OSV severity. On these, the chosen model reaches ROC-AUC 0.705 but precision is only 0.449 at the 0.5 threshold. The ranking is useful, but the threshold must be higher for zero-score advisories.
  - The top-ranked ones are npm GHSA advisories about packages that download binaries over plain HTTP, such as `windows-iedriver` and `jstestdriver`. GitHub labels most of these HIGH.

### Task B: package groups

The clustering population is 4,394 packages that are found in their registry and are not only malware.

- Silhouette for k-means with all 9 features: k=3 0.379, k=4 0.388, k=5 0.331, k=6 0.343, k=7 0.325, k=8 0.323.
- Bisecting k-means was lower at every k (0.18 to 0.36).
- The rule "smallest k within 0.02 of the best" chose **k = 3**.
- K-means on the 4 primary-data features alone gets higher silhouettes (0.54 to 0.60). That does not mean better groups: silhouettes from different feature sets cannot be compared. With only advisory counts and scores, the groups just split by size. The registry features are what separate maintained packages from abandoned ones.

| Cluster | Packages | Median affected versions | Median advisories | Mean max score | Median days since last release | % no release in 2 years | Median dependents | Examples | Our name |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 1,222 | 10.5 | 1 | 3.11 | 1,148 | 59.7 | 4 | graphql-code-generator, apollo-server-core, ajv | older packages, mostly low or unscored advisories |
| 1 | 1,234 | 74.5 | 2 | 7.41 | 16 | 1.5 | 84 | rsshub, firebase, gatsby, next | large, active, widely used |
| 2 | 1,938 | 5 | 1 | 8.72 | 1,771 | 72.2 | 4 | knex, thinkjs, steroids | small, abandoned, with a severe advisory |

Cluster 2 is the risk group for use case 2. It holds 44% of the clustered packages, most have not released in two years, and their worst advisory is usually High or Critical.

### Task C: next-year advisories

The population is 3,466 packages with a confirmed advisory before 2024. 272 of them (7.8%) got a new confirmed advisory in 2024. Train has 2,830 packages and test has 636.

| Model | Test ROC-AUC | Test PR-AUC | Precision (class 1) | Recall (class 1) | Macro F1 |
| --- | --- | --- | --- | --- | --- |
| Baseline: more than 1 advisory so far | 0.803 | 0.420 | 0.190 | 0.792 | 0.558 |
| Logistic regression | 0.890 | 0.505 | 0.833 | 0.189 | 0.635 |
| **Random forest** | **0.900** | **0.547** | 0.875 | 0.132 | 0.595 |
| Gradient-boosted trees | 0.876 | 0.439 | 0.667 | 0.264 | 0.670 |

Random forest feature importance, top 6:

| Feature | Importance |
| --- | --- |
| advisories so far | 0.32 |
| days since last advisory | 0.18 |
| releases in the last 180 days | 0.12 |
| days since last release | 0.10 |
| releases so far | 0.09 |
| package age | 0.07 |

Past advisories are the strongest sign, but release activity adds to it. Busy packages get more advisories, probably because more people look at them. The models rank much better than the baseline, but at the 0.5 threshold they flag only a few packages. Use case 2 therefore uses the ranking, not the yes/no answer: 75% of the random forest's top 20 test packages got a 2024 advisory, against 55% for the top 20 by advisory count and 8% of all test packages.

## What we tried and what did not work

- **Picking the model by accuracy.** We dropped this idea. With 58% positives, accuracy rewards predicting "High" for everything, so we pick by validation PR-AUC.
- **Feature size for tree models.** Tree models use 2^12 hashed text features and the linear models use 2^16. We chose this to keep tree training fast. We did not test 2^16 for trees.
- **Bisecting k-means.** Lower silhouette at every k, so we did not use it.
- **Time split.** All models lose 0.10 to 0.18 PR-AUC on 2024+ advisories. We report this instead of hiding it.

## How to run it

1. Make sure stage 04 finished.
2. Open `05_modeling.py`, attach **Serverless** and click **Run all**. This takes about 4 minutes locally; check the time on serverless.
3. Check that "CVE/ID groups appearing in both train and test" prints 0, then copy the "05 Modeling summary" into our team chat.

Depends on: `04_secondary_data`. Used by: `06_ai_query`, `07_use_cases`, `08_dashboard_results_story`.

## Results from our Databricks run

Ran in our Databricks Free Edition workspace on Serverless compute in December 2026. Task A, severity triage, on the grouped test set (`gold.model_results`, figure `docs/figures/Databricks/05_severity_models.png`):

| Model | Test PR-AUC | ROC-AUC | Macro F1 at 0.5 | Recall (High/Critical) |
| --- | --- | --- | --- | --- |
| Random forest (selected) | 0.855 | 0.795 | 0.636 | 0.900 |
| Gradient-boosted trees | 0.840 | 0.811 | 0.726 | 0.838 |
| Logistic regression | 0.825 | 0.795 | 0.727 | 0.840 |
| Naive Bayes (text only) | 0.774 | 0.739 | 0.678 | 0.864 |
| Baseline: keyword rule | 0.764 | 0.593 | 0.498 | 0.232 |
| Logistic regression without text (ablation) | 0.671 | 0.612 | 0.559 | 0.786 |
| Baseline: majority class | 0.584 | 0.500 | 0.369 | 1.000 |

We kept the random forest because it ranks best (highest PR-AUC) and finds the most High/Critical advisories (recall 0.90), which is what a triage list needs. Logistic regression and gradient-boosted trees have a better macro F1 at the fixed 0.5 threshold, so the choice depends on using the model as a ranking, not as a yes/no label.

Task C, next-year advisories, on the test set:

| Model | Test PR-AUC | ROC-AUC | Precision | Recall |
| --- | --- | --- | --- | --- |
| Random forest | 0.555 | 0.897 | 0.900 | 0.170 |
| Logistic regression | 0.505 | 0.890 | 0.833 | 0.189 |
| Gradient-boosted trees | 0.440 | 0.876 | 0.667 | 0.264 |
| Baseline: more than 1 advisory so far | 0.420 | 0.803 | 0.190 | 0.792 |

All three models rank packages better than the simple rule (ROC-AUC about 0.88 to 0.90 against 0.80), and the random forest has the best PR-AUC. At the 0.5 threshold they are very precise but catch fewer than a fifth of the packages that do get a new advisory, so the score is useful for ranking a short watchlist, not for flagging every package.

For task A only the random forest differs from the local test (0.849 locally); the other models and baselines give the same values. Task B (package groups) ran in the same notebook; its numbers in this README are from the local test.

**What did not work on Serverless and how we fixed it:** Spark ML's `BisectingKMeans` could not be used on Serverless compute. Because the clustering population is small (one row per package), we collect it to pandas, scale it the same way as Spark's `StandardScaler` (sample standard deviation), and run scikit-learn's `BisectingKMeans` for the comparison with k-means. The rest of the modeling stays in Spark ML.
