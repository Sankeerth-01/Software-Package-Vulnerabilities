# 08 Dashboard, results and story

**Status:** run in our Databricks workspace. The story notebook saved figures 01 to 08 (copied to `docs/figures/Databricks/`), and we built the AI/BI dashboard in our workspace: 4 pages and 17 datasets. Its export is `dashboard.lvdash.json` in this folder.

## What this stage does

It brings the whole project together for a reader who has not seen our notebooks:

- `08_results_story.py` is the final story notebook. It reads only Gold tables and draws the 8 charts we use in the slides. It saves each chart as a PNG in the `workspace.gold.figures` volume. It also runs final checks that the quoted numbers match the tables, and saves the results to `gold.story_checks`.
- `dashboard_queries.sql` holds the 17 SQL datasets for the Databricks AI/BI dashboard. Each dataset's header comment names the chart type and the fields to use.

## Why

The guide asks for a dashboard or story that shows the research questions, the comparisons, the model results and what they mean. It also asks that figures match the verified tables. Areas 7 (more graphs) and 17 (stronger findings) are covered here.

## Inputs

These Gold tables come from stages 03 to 07:

| From stage | Tables |
| --- | --- |
| 03 | `lorenz_points`, `package_profile` |
| 04 | `associations_validated`, `secondary_match_report` |
| 05 | `model_results`, `cluster_profiles` |
| 06 | `ai_eval` (optional) |
| 07 | `uc1_*`, `uc2_*` |

## Outputs

- The PNG figures `01_record_composition.png` to `08_inactive_share.png`, saved in `/Volumes/workspace/gold/figures/`.
- The table `gold.story_checks`.
- The dashboard "DiB-25 vulnerability burden: what is real and what to watch". Its link goes here once it is published.

## Build the dashboard (in our workspace)

1. In the left sidebar, click **Dashboards**, then **Create dashboard**. Rename it to "DiB-25 vulnerability burden: what is real and what to watch".
2. Open the **Data** tab. For each block in `dashboard_queries.sql`:
   1. Click **Create from SQL** and paste the block.
   2. Click **Run**.
   3. Rename the dataset to the name in the block header, for example `d02_record_composition`.
3. Open the **Canvas** tab and add four pages:
   1. **Is the burden real?** Add counters from `d01`, a stacked bar from `d02`, a grouped bar from `d03`, a line chart from `d04` (filter `scope = vulnerabilities_only`), and a table from `d05`.
   2. **Triage.** Add the zero-score reasons (`d06`), the triage table (`d07`) with a `package_manager` filter, the model results (`d08`), the ai_query results (`d09`), and the high and critical vulnerabilities by type (`d10`).
   3. **Maintenance and timing.** Add the coverage (`d11`), the watchlist (`d12`), the fix timing (`d13`), the release bursts (`d14`), the latest-version check (`d15`), and the clusters (`d16`).
   4. **Data sources.** Add the match rates (`d17`), plus a text box with the source URLs and download dates from `data/secondary/*_manifest.json`.
4. Give every widget a title that states the finding, not only the measure. Example: "Most RubyGems rows are malware reports" instead of "Record composition".
5. Click **Publish**, then copy the link into this README. Take a screenshot of each page and save it under `docs/figures/dashboard/`.

Chart colours: use the same colour for each ecosystem on every page.

| Ecosystem | Colour |
| --- | --- |
| cargo | blue `#257de0` |
| npm | orange `#f47230` |
| pypi | aqua `#00b894` |
| rubygems | yellow `#f2a600` |

These four colours were checked for colour-blind separation. Orange, aqua and yellow have low contrast on white, so keep data labels or a table next to those charts.

## Run order and reproduce

Run this stage last, after stages 01 to 07. Open `08_results_story.py`, keep `catalog = workspace` and leave `figure_dir` blank, then click **Run all**. It only reads Gold tables, so it takes about a minute.

## What worked and what failed

Filled in from real runs only:

- Local test (PySpark 4.0.1, our full data): _see `tests_local/evidence/`_.
- Databricks run (Serverless, December 2026): the story notebook ran on our Gold tables and saved the 8 figures in `docs/figures/Databricks/`. We built the dashboard from `dashboard_queries.sql` with 4 pages (Vulnerability Burden; Triage, ML and AI; Maintenance and Release Risk; Data Validation) and exported it as `dashboard.lvdash.json`. To load it in another workspace, use **Dashboards > Create > Import dashboard from file**.
