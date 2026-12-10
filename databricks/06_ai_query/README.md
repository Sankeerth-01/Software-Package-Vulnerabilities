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
| v3 | `responseFormat => 'STRUCT<category, attack_vector, user_interaction_required, summary>'` | Forces valid JSON, and adds two fields our data lacks plus a one-line summary for the dashboard. |
| v3 repeat | v3 again on 30 rows | Measures how stable the answers are at temperature 0. |

All prompts use `temperature = 0` and `failOnError => false`. A failed row returns an error message instead of stopping the batch, and errors are counted.

## Inputs and outputs

**Inputs:**

- `gold.advisory_enriched` (stage 04)
- `gold.severity_test_predictions` (stage 05)
- `gold.associations_validated` (stage 04)

**Outputs:**

| Table | Contents |
| --- | --- |
| `gold.ai_runs` | Every call: advisory, prompt version, endpoint, time, answer, error (appended, so it keeps history) |
| `gold.ai_cache_<version>` | The saved answers of each experiment, so the endpoint is called once per row |
| `gold.ai_eval` | One row per experiment, version and metric |
| `gold.ai_package_notes` | Experiment C notes with `numbers_checked_ok` |
| `gold.ai_vuln_type` | Final labels for all vulnerability advisories (only after `full_run = yes`) |

## How to run it

1. In Databricks, click **Serving** in the left sidebar. Find a pay-per-token Foundation Model endpoint, for example `databricks-meta-llama-3-3-70b-instruct`, and copy its exact name. Endpoint names change over time, so use what our workspace shows.
2. Open `06_ai_query.py` and attach **Serverless**. Set the widgets:
   - `endpoint` to the copied name
   - `sample_size` to `200`
   - `full_run` to `no`
   - `dry_run` to `no`
3. Click **Run all**. This makes about 700 model calls. Check the printed metrics and a few answers by eye.
4. If v3 beats the keyword baseline, set `full_run` to `yes` and run the section 6 cell. This labels about 9,500 distinct descriptions (9,498 in our local test) once. Free Edition has a daily usage limit, so run this cell once and keep the table.
5. Copy the "06 ai_query summary" into our team chat and record the endpoint name, the date and any errors below.

Depends on: `04_secondary_data` and `05_modeling`. Used by: `07_use_cases` and `08_dashboard_results_story`.

## Local dry run (not an LLM result)

The dry run replaces `ai_query` with the keyword rule, so its "accuracy" is the keyword rule's accuracy. It checks only that every cell runs, every table is written and every metric is computed. Log: _see `tests_local/evidence/local_test_06_dry_run_2026-12-06.log`_.

## What we tried and what did not work

Filled in from our real run: answers that broke the label list, error messages, prompt changes and why.

- Design choice (before running): we planned `localCheckpoint()` to avoid calling the endpoint twice for the same rows. On serverless compute that is not reliable, so each experiment writes its answers to a `gold.ai_cache_<version>` table and reads them back.

## Results from our Databricks run

Ran in our Databricks Free Edition workspace on Serverless compute in December 2026. Endpoint: `databricks-meta-llama-3-3-70b-instruct`, temperature 0.

Experiment A, weakness category, agreement with the CWE-based reference category (`gold.ai_eval`, figure `docs/figures/Databricks/06_ai_prompt_versions.png`):

| Approach | Accuracy | Macro F1 | Invalid answers | Rows |
| --- | --- | --- | --- | --- |
| Keyword rule (baseline) | 0.630 | 0.585 | 0% | 200 |
| Prompt v2 (label list) | 0.905 | 0.891 | 0% | 200 |
| Prompt v3 (structured JSON output) | 0.900 | 0.896 | 0% | 200 |

Running v3 twice on 30 rows gave the same label every time (repeat agreement 1.0), so the answers are stable at temperature 0.

Both prompts beat the keyword rule by 27 to 28 points. We chose v3: its accuracy is almost the same as v2, but it always returns valid JSON with extra fields (attack vector, user interaction, summary). Example: for npm `lodash.merge` (GHSA-2m96-9w4j-wgv7) the keyword rule says "Malicious package" because the text mentions "a malicious user", while the reference category is prototype pollution. Experiment B, LLM severity check, on the same 200 test rows:

| Approach | Accuracy | F1 (High/Critical) | Precision | Recall |
| --- | --- | --- | --- | --- |
| LLM zero-shot | 0.600 | 0.675 | 0.589 | 0.790 |
| Our Spark ML model (stage 05) | 0.630 | 0.706 | 0.605 | 0.848 |

Our trained model beat the zero-shot LLM on every measure, so we did not use the LLM to predict severity. This is a useful negative result: the LLM is strong at naming the type of weakness (experiment A) but weaker than a model trained on our own labels at judging severity.

Experiment C, package notes: in all 20 generated notes, every number the LLM quoted was supported by our tables (share of supported numbers 1.0).

**What did not work and how we fixed it:** passing the v3 `responseFormat` as a `STRUCT<...>` type string did not work for us on the endpoint. We now pass a JSON schema (`json_schema`, `strict: true`) and added a one-row test cell before the sample run, so a format error shows up after one call instead of after the whole sample.

We did not do the full run: `category_source` in `gold.uc1_high_critical_by_type` is "OSV CWE mapping", so the dashboard's "High/Critical advisories by weakness type" chart uses OSV's CWE IDs. Labelling every advisory with v3 (`full_run = yes`) is our next step, and would also cover advisories that have no CWE ID.
