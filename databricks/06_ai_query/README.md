# 06 ai_query: vulnerability types and an LLM severity check

> **Status: run in our Databricks workspace** with the pay-per-token endpoint `databricks-meta-llama-3-3-70b-instruct`. The prompt comparison in "Results from our Databricks run" is a real LLM result. The "Local dry run" section is only the earlier plumbing test, where a keyword rule stood in for the model.

## What this stage does

DiB-25 gives each advisory a score and a free-text description, but not the *kind* of weakness:

- cross-site scripting
- denial of service
- prototype pollution
- and so on

We use Databricks `ai_query()` to read each description and return a structured label. We check those labels against an independent answer, then use them in use case 1 and the dashboard.

| Experiment | Question | How we judge quality |
| --- | --- | --- |
| A. Type extraction, prompts v1, v2, v3 | Can an LLM label the weakness type reliably? Which prompt works best? | Compared with the CWE IDs that GitHub reviewers assigned (from OSV, stage 04), mapped to our 12 categories: accuracy, macro F1, share of invalid answers, agreement when we ask twice. A keyword rule is the baseline. |
| B. Zero-shot severity | Can the LLM spot High/Critical advisories better than our Spark ML model from stage 05? | The same test advisories as stage 05, with precision, recall, F1 and accuracy for both. |
| C. Package notes | Can it turn our Gold numbers into two-sentence notes for maintainers without inventing facts? | Code checks that every number in each note appears in the input facts. |

## Why this is a meaningful use of AI

- The labels fill a real gap: only some advisories have CWE IDs, and DiB-25 has none. With the labels, use case 1 can say *what kinds* of vulnerabilities make up the confirmed high/critical burden in each ecosystem.
- We judge the model against an independent reference (GitHub CWE IDs) and a cheap baseline (keywords), so we can say whether the LLM is worth its cost.
- Experiment B tests a stronger claim, "an LLM can replace the severity model", and is designed so that it can fail.

## Prompt versions

| Version | What changed | Why |
| --- | --- | --- |
| v1 | Open question: "What type of vulnerability is this?" (20 rows only) | Shows why a fixed label list is needed. We expect free-text answers that cannot be compared. |
| v2 | Fixed list of 12 labels; answer with the label only | Makes answers comparable. Anything outside the list counts as invalid. |
| v3 | `responseFormat` with a strict JSON schema: `category`, `attack_vector`, `user_interaction_required`, `summary` | Forces valid JSON, and adds two fields our data lacks plus a one-line summary for the dashboard. |
| v3 repeat | v3 again on 30 rows | Measures how stable the answers are at temperature 0. |

All prompts use `temperature = 0` and `failOnError => false`. A failed row returns an error message instead of stopping the batch, and errors are counted.

## Inputs and outputs

**Inputs:**

- `gold.advisory_enriched` (stage 04)
- `gold.severity_test_predictions` (stage 05)
- `gold.associations_validated` (stage 04)
- `gold.uc1_triage_list` (stage 07), for the final v2 labels on the top 100 triage advisories

**Outputs:**

| Table | Contents |
| --- | --- |
| `gold.ai_runs` | Every call: advisory, prompt version, endpoint, time, answer, error (appended, so it keeps history) |
| `gold.ai_cache_<version>` | The saved answers of each experiment, so the endpoint is called once per row |
| `gold.ai_eval` | One row per experiment, version and metric |
| `gold.ai_package_notes` | Experiment C notes with `numbers_checked_ok` |
| `gold.TABLE_NAME` | v2 weakness labels for the top 100 advisories of the use case 1 triage list |
| `gold.ai_vuln_type` | v3 labels for all vulnerability advisories (only after `full_run = yes`; not run yet, see below) |

## How to run it

1. In Databricks, click **Serving** in the left sidebar. Find a pay-per-token Foundation Model endpoint, for example `databricks-meta-llama-3-3-70b-instruct`, and copy its exact name. Endpoint names change over time, so use what our workspace shows.
2. Open `06_ai_query.py` and attach **Serverless**. Set the widgets:
   - `endpoint` to the copied name
   - `sample_size` to `200`
   - `full_run` to `no`
   - `dry_run` to `no`
3. Click **Run all**. This makes about 700 model calls. Check the printed metrics and a few answers by eye.
4. Label the top 100 advisories of the triage list with prompt v2 (writes `gold.TABLE_NAME`). This runs after `07_uc1_real_burden_and_triage` has built `gold.uc1_triage_list`.
5. Optional: if v3 beats the keyword baseline, set `full_run` to `yes` and run the section 6 cell. This labels about 9,500 distinct descriptions (9,498 in our local test) once. Free Edition has a daily usage limit, so run this cell once and keep the table.
6. Copy the "06 ai_query summary" into our team chat and record the endpoint name, the date and any errors below.

Depends on: `04_secondary_data` and `05_modeling` (and `07_use_cases` for step 4). Used by: `07_use_cases` and `08_dashboard_results_story`.

## Local dry run (not an LLM result)

The dry run replaces `ai_query` with the keyword rule, so its "accuracy" is the keyword rule's accuracy. It checks only that every cell runs, every table is written and every metric is computed. Log: [`local_test_06_dry_run_2026-12-06.log`](../../tests_local/evidence/local_test_06_dry_run_2026-12-06.log).

## What we tried and what did not work

- **v1, an open question, did not work.** Only 1 of 20 answers exactly matched one of our labels. The rest were free text that could not be compared, so we gave the model a fixed list of 12 labels (v2).
- **The first v3 format failed.** Passing `responseFormat` as a `STRUCT<...>` type string did not work on the endpoint. We switched to a strict JSON schema (`json_schema`, `strict: true`) and added a one-row test cell before the sample run, so a format error shows up after one call instead of after the whole sample.
- **Duplicate texts in the sample.** Our first sample took rows from `advisory_enriched`, where the same advisory appears under several ecosystems (often wrong links). The same text showed up to 4 times. We now take one row per advisory, keeping the ecosystem OSV confirms.
- **`localCheckpoint()` was not reliable on serverless compute.** We planned it so the endpoint would be called only once per row. Instead, each experiment writes its answers to a `gold.ai_cache_<version>` table and reads them back.
- **The LLM as a severity judge did not beat our model** (experiment B). We kept the Spark ML model for severity.
- **v2 or v3 for the final labels.** v3 gives more fields, but for the triage list we only needed the category. v2 is almost as accurate (0.905 against 0.900) and uses fewer tokens, so we used v2 on the top 100 triage advisories.
- **Full run not done.** Labelling all ~9,500 descriptions with v3 would use much of Free Edition's daily limit, so we left it for future work.

## Results from our Databricks run

Ran in our Databricks Free Edition workspace on Serverless compute in December 2026. Endpoint: `databricks-meta-llama-3-3-70b-instruct`, temperature 0.

Experiment A, weakness category, agreement with the CWE-based reference category (`gold.ai_eval`, figure `docs/figures/Databricks/06_ai_prompt_versions.png`):

| Approach | Accuracy | Macro F1 | Invalid answers | Rows |
| --- | --- | --- | --- | --- |
| Keyword rule (baseline) | 0.630 | 0.585 | 0% | 200 |
| Prompt v2 (label list) | 0.905 | 0.891 | 0% | 200 |
| Prompt v3 (structured JSON output) | 0.900 | 0.896 | 0% | 200 |

Running v3 twice on 30 rows gave the same label every time (repeat agreement 1.0), so the answers are stable at temperature 0.

Both prompts beat the keyword rule by 27 to 28 points. v3 gives the most structure: it always returns valid JSON with extra fields (attack vector, user interaction, summary). For the final labels on the top 100 triage advisories we used v2, because we only needed the category, its accuracy is almost the same, and it uses fewer tokens. Example: for npm `lodash.merge` (GHSA-2m96-9w4j-wgv7) the keyword rule says "Malicious package" because the text mentions "a malicious user", while the reference category is prototype pollution.

Experiment B, LLM severity check, on the same 200 test rows:

| Approach | Accuracy | F1 (High/Critical) | Precision | Recall |
| --- | --- | --- | --- | --- |
| LLM zero-shot | 0.600 | 0.675 | 0.589 | 0.790 |
| Our Spark ML model (stage 05) | 0.630 | 0.706 | 0.605 | 0.848 |

Our trained model beat the zero-shot LLM on every measure, so we did not use the LLM to predict severity. This is a useful negative result: the LLM is strong at naming the type of weakness (experiment A) but weaker than a model trained on our own labels at judging severity.

Experiment C, package notes: in all 20 generated notes, every number the LLM quoted was supported by our tables (share of supported numbers 1.0).

**Final use:** we labelled the top 100 advisories of the use case 1 triage list with prompt v2 (`gold.TABLE_NAME`), so a reviewer sees what kind of weakness each one is. We did not do the full run on all advisories: `category_source` in `gold.uc1_high_critical_by_type` is "OSV CWE mapping", so the dashboard's "High/Critical advisories by weakness type" chart uses OSV's CWE IDs. Labelling every advisory with v3 (`full_run = yes`) is our next step, and would also cover advisories that have no CWE ID.
