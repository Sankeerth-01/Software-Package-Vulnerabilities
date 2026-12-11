# 08 Dashboard, results and story

> **Status: run in our Databricks workspace.** The story notebook ran on Databricks Free Edition (Serverless), saved figures 01 to 08 (copied to [`docs/figures/Databricks/`](../../docs/figures/Databricks/)) and passed all 6 of its final checks. We built the AI/BI dashboard in our workspace with 4 pages and 17 datasets. Its export is [`dashboard.lvdash.json`](dashboard.lvdash.json) in this folder.

**Dashboard:** [DiB-25 vulnerability burden: what is real and what to watch](https://dbc-b4c910e8-b7e9.cloud.databricks.com/dashboardsv3/01f1f1f5b0451d82b671082cee81c657/published?o=7474649729041667)

## What this stage does

It brings the whole project together for a reader who has not seen our notebooks:

- `08_results_story.py` is the final story notebook. It reads only Gold tables and draws the 8 charts we use in the slides. It saves each chart as a PNG in the `workspace.gold.figures` volume. It also runs final checks that the quoted numbers match the tables, and saves the results to `gold.story_checks`.
- `dashboard_queries.sql` holds the 17 SQL datasets for the Databricks AI/BI dashboard. Each dataset's header comment names the page, the chart type and the fields to use.
- `dashboard.lvdash.json` is the export of the finished dashboard, so it can be imported into another workspace without rebuilding it by hand.

## Why it is needed

The project guide asks for a cohesive presentation of the results: what we investigated, what we found, what evidence supports it and why it matters. The figures and the dashboard must also agree with the verified tables. This stage covers improvement areas 7 (more graphs) and 17 (stronger findings).

## Inputs

These Gold tables come from stages 03 to 07:

| From stage | Tables |
| --- | --- |
| 03 | `lorenz_points`, `package_profile` |
| 04 | `associations_validated`, `secondary_match_report` |
| 05 | `model_results`, `cluster_profiles` |
| 06 | `ai_eval` |
| 07 | `uc1_*`, `uc2_*` |

## Outputs

| Output | Where | Contents |
| --- | --- | --- |
| 8 PNG figures | `/Volumes/workspace/gold/figures/`, copied to `docs/figures/Databricks/` | The story charts used in the slides |
| `gold.story_checks` | Gold table | One row per final check: name, pass or fail, detail |
| AI/BI dashboard | Our workspace ([https://dbc-b4c910e8-b7e9.cloud.databricks.com/dashboardsv3/01f1f1f5b0451d82b671082cee81c657/published?o=7474649729041667](DASHBOARD_LINK)); export in `dashboard.lvdash.json` | 4 pages, 17 datasets, 35 widgets |
| Dashboard screenshots | `docs/figures/dashboard/` | One image per page |

## Results

### The story in 8 figures (from our Databricks run)

| # | Figure | What it shows |
| --- | --- | --- |
| 1 | [Record composition](../../docs/figures/Databricks/01_record_composition.png) | Only 7% of Cargo rows are confirmed Cargo advisories; 71% are wrong links. npm is 91% confirmed, PyPI 98%, RubyGems 93%. |
| 2 | [Lorenz curves, confirmed only](../../docs/figures/Databricks/02_lorenz_confirmed.png) | The burden is still concentrated in a few packages after cleaning, most of all in npm. |
| 3 | [Top 1% before and after](../../docs/figures/Databricks/03_top1pct_before_after.png) | npm's top 1% share falls from 52% to 28% once malware reports and wrong links are removed. RubyGems 21% to 10%; PyPI barely moves (16% to 15%). |
| 4 | [Why scores are zero](../../docs/figures/Databricks/04_zero_score_reasons.png) | 93% of npm zero scores are malware reports; 89% of PyPI zero scores have no severity in OSV. A zero does not mean "safe". |
| 5 | [Severity models](../../docs/figures/Databricks/05_severity_models.png) | Random forest reaches test PR-AUC 0.855, against 0.764 for the keyword rule and 0.584 for the majority class. |
| 6 | [ai_query prompt versions](../../docs/figures/Databricks/06_ai_prompt_versions.png) | The LLM agrees with the CWE-based category 90.5% (v2) and 90.0% (v3) of the time, against 63% for keywords. |
| 7 | [Fix timing](../../docs/figures/Databricks/07_fix_timing.png) | 60% of dated fixes came out up to a year before the advisory; only 12% came more than 7 days after. |
| 8 | [Inactive share](../../docs/figures/Databricks/08_inactive_share.png) | Of watchlist candidates, 59% of npm packages had no release in two years, against 33% RubyGems, 25% PyPI and 5% Cargo. |

### Dashboard pages

| Page | Datasets | What a reader learns |
| --- | --- | --- |
| [01 - Vulnerability Burden](../../docs/figures/dashboard/page1_vulnerability_burden.png) | d01 to d05 | How much of the recorded burden is real, and how concentrated it is before and after cleaning |
| [02 - Triage, ML and AI](../../docs/figures/dashboard/page2_triage_ml_ai.png) | d06 to d10 | Why scores are zero, the ranked triage list, model results, ai_query results and High/Critical by weakness type |
| [03 - Maintenance and Release Risk](../../docs/figures/dashboard/page3_maintenance_release_risk.png) | d11 to d16 | The 146-package watchlist, fix timing, release bursts, latest-version check and package clusters |
| [04 - Data Validation](../../docs/figures/dashboard/page4_data_validation.png) | d17 | OSV and registry match rates, with source URLs and download dates |

### Final checks (`gold.story_checks`)

All 6 checks passed in Databricks:

| Check | Result |
| --- | --- |
| Record composition covers every Silver row | 884,137 of 884,137 |
| Validated table keeps every Silver row | pass |
| Every validated row has an OSV status | pass |
| Package profile matches the Phase 2 package count | 17,583 |
| Confirmed rows equal the sum in `uc1_record_composition` | 835,946 |
| Every severity model has test metrics | 7 models |

## How to run it

Run this stage last, after stages 01 to 07.

**Story notebook**

1. Open `08_results_story.py` and attach **Serverless**.
2. Keep `catalog = workspace` and leave `figure_dir` blank.
3. Click **Run all**. It only reads Gold tables, so it takes about a minute.
4. Check that the last cell prints "6 of 6 checks passed".
5. Download the 8 PNGs from **Catalog > workspace > gold > Volumes > figures** if you need them for slides.

**Dashboard, quick way (import)**

1. In the left sidebar, click **Dashboards**, then **Create > Import dashboard from file**.
2. Choose `dashboard.lvdash.json` from this folder.
3. Open each dataset in the **Data** tab and click **Run** so the widgets load from your Gold tables.

**Dashboard, from scratch (if the import is not available)**

1. Click **Dashboards > Create dashboard** and rename it "DiB-25 vulnerability burden: what is real and what to watch".
2. Open the **Data** tab. For each block in `dashboard_queries.sql`:
   1. Click **Create from SQL** and paste the block.
   2. Click **Run**.
   3. Rename the dataset to the name in the block header, for example `d02_record_composition`.
3. Open the **Canvas** tab and add the four pages. Each block header in `dashboard_queries.sql` names its page and chart type:
   1. **01 - Vulnerability Burden**: counters from `d01`, a stacked bar from `d02`, a grouped bar from `d03`, a line chart from `d04` (filter `scope = vulnerabilities_only`) and a table from `d05`.
   2. **02 - Triage, ML and AI**: the zero-score reasons (`d06`), the triage table (`d07`) with a `package_manager` filter, the model results (`d08`), the ai_query results (`d09`) and High/Critical by weakness type (`d10`).
   3. **03 - Maintenance and Release Risk**: coverage (`d11`), the watchlist (`d12`), fix timing (`d13`), release bursts (`d14`), the latest-version check (`d15`) and the clusters (`d16`).
   4. **04 - Data Validation**: the match rates (`d17`), plus a text box with the source URLs and download dates from `data/secondary/*_manifest.json`.
4. Give every widget a title that states the finding, not only the measure. Example: "Most RubyGems rows are malware reports" instead of "Record composition".
5. Click **Publish**.

**Chart colours:** the same colour for each ecosystem on every page.

| Ecosystem | Colour |
| --- | --- |
| cargo | blue `#257de0` |
| npm | orange `#f47230` |
| pypi | aqua `#00b894` |
| rubygems | yellow `#f2a600` |

These four colours were checked for colour-blind separation. Orange, aqua and yellow have low contrast on white, so we keep data labels or a table next to those charts.

Depends on: stages 01 to 07. This is the last stage.

## What we tried, what worked and what did not

- **Local test first.** We ran the story notebook on local PySpark 4.0.1 with our full data before Databricks. All checks passed and all 8 figures were drawn. Log: [`local_test_08_story_2026-12-06.log`](../../tests_local/evidence/local_test_08_story_2026-12-06.log).
- **The local ai_query numbers were placeholders.** In the local test, `ai_eval` only held dry-run rows, where a keyword rule stood in for the LLM (marked `_DRY_RUN`). The figures in `docs/figures/Databricks/` and dashboard dataset `d09` use the real LLM results from our Databricks run.
- **The weakness-type chart could not use AI labels for every advisory.** We planned `d10` (High/Critical by weakness type) on the ai_query labels for all advisories. The full v3 run was not done (see [stage 06](../06_ai_query/README.md)), so `d10` uses the OSV CWE mapping. Its `category_source` column says so.
- **Page plan changed.** Our first plan had pages called "Is the burden real?", "Triage", "Maintenance and timing" and "Data sources". When we built the dashboard we renamed them to match what each page actually holds, and moved the ML and ai_query results onto the triage page.
- **Rebuilding by hand is slow.** Recreating 17 datasets and 35 widgets by hand takes a long time and is easy to get wrong, so we exported the finished dashboard as `dashboard.lvdash.json`. Importing it is the recommended way to reproduce it.
- **Checking numbers in code, not by hand.** Instead of copying numbers into the slides and READMEs by hand, the notebook checks the key totals against the Gold tables and saves the results to `gold.story_checks`. That way the slides, the READMEs and the dashboard quote the same numbers.
