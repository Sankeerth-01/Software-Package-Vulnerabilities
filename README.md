# Software package vulnerabilities (EAS 587, Fall 2026)

Team: Manik Kashikar, Praveen Kumar, Sankeerth Reddy.

## What this project is about

Modern software depends on packages from npm, PyPI, Cargo and RubyGems. When one of those packages has a security vulnerability, every project that uses it can be exposed. We study the **DiB-25** export from Zenodo record 15432733, version 3. It is a CSV of 911,279 package-version-advisory associations across the four ecosystems.

- **Phase 1** defined the questions.
- **Phase 2** cleaned and analysed the data with Python and DuckDB.
- **Phase 3** rebuilds the whole project as a documented Databricks workflow. It adds two secondary sources, machine learning, `ai_query()` and two use cases.

## Research questions

**Main question (Phase 1):** How can we efficiently analyze millions of package-version records to identify and characterize vulnerable dependencies across npm, PyPI, Cargo and RubyGems?

**Supporting questions:**

1. How are vulnerabilities distributed across package managers, versions and severity levels?
2. Do the most recent versions of packages still carry known vulnerabilities?
3. What data quality and structural issues must be handled to compare the four ecosystems fairly?
4. How much exposure is direct versus transitive? We could not answer this: DiB-25 has no dependency edges. See the limitations.

**Phase 3 use cases:**

| Use case | Question | Who would use it |
| --- | --- | --- |
| [UC1: Real burden and triage](databricks/07_use_cases/README.md#use-case-1) | How much of the recorded vulnerability burden is real? Which unscored advisories should be looked at first? | Security teams that rank risky dependencies, builders of dependency scanners, researchers comparing ecosystems |
| [UC2: Maintenance risk](databricks/07_use_cases/README.md#use-case-2) | Which widely used vulnerable packages look unmaintained? Do releases warn us before advisories? | Teams choosing or replacing dependencies, open-source security funders, registry security teams |

## Architecture

```
            Zenodo DiB-25 CSV (820 MB)                      OSV.dev bulk export        npm / PyPI / crates.io / RubyGems APIs
                     |                                        (tools/fetch_osv_records.py)   (tools/fetch_registry_metadata.py)
                     v                                                  \                     /
   Volume  workspace.bronze.raw_files/data.csv              Volume  workspace.bronze.raw_files/secondary/*
                     |                                                    |
 01 BRONZE   bronze.associations_raw (911,279 rows, all text)   bronze.osv_records_raw, bronze.registry_*_raw
                     |                                                    |
 02 SILVER   silver.associations (884,137 rows)                 silver.osv_advisories, silver.osv_affected,
             + quarantine, column_profile, quality_checks       silver.registry_versions, silver.registry_packages
                     |                                                    |
 03 GOLD     advisory_profile, package_profile, burden_shares,  04 GOLD  associations_validated, advisory_enriched,
             lorenz_points, ecosystem_summary, ...                       package_profile_enriched, fix_release_timing, ...
                     \______________________________   _______________________________/
                                                    \ /
 05 ML        severity triage (LR, NB, RF, GBT), package clusters (k-means), next-year advisory model
 06 AI        ai_query(): vulnerability type labels, LLM severity check, checked package notes
 07 USE CASES uc1_* and uc2_* tables
 08 STORY     dashboard (17 SQL datasets) + results story notebook with figures and final checks
```

Everything runs on **Databricks Free Edition with serverless compute** and Unity Catalog. Catalog `workspace` holds the schemas `bronze`, `silver` and `gold`. Tables are Delta. We used Spark for all processing in stages 01 to 08 (area 16). The two download scripts in `tools/` use only the Python standard library and run outside Databricks, because Free Edition limits outbound internet.

## Repository layout and the eight sections

| Section | Folder | Main artifact | README |
| --- | --- | --- | --- |
| 1 Bronze ingest | `databricks/01_bronze_ingest/` | `01_bronze_ingest.py` | [README](databricks/01_bronze_ingest/README.md) |
| 2 Silver clean | `databricks/02_silver_clean/` | `02_silver_clean.py` | [README](databricks/02_silver_clean/README.md) |
| 3 Gold build | `databricks/03_gold_build/` | `03_gold_build.py` | [README](databricks/03_gold_build/README.md) |
| 4 Secondary data | `databricks/04_secondary_data/` | `04_secondary_data.py` | [README](databricks/04_secondary_data/README.md) |
| 5 Modeling | `databricks/05_modeling/` | `05_modeling.py` | [README](databricks/05_modeling/README.md) |
| 6 ai_query | `databricks/06_ai_query/` | `06_ai_query.py` | [README](databricks/06_ai_query/README.md) |
| 7 Use cases | `databricks/07_use_cases/` | `07_uc1_real_burden_and_triage.py`, `07_uc2_maintenance_risk.py` | [README](databricks/07_use_cases/README.md) |
| 8 Dashboard and story | `databricks/08_dashboard_results_story/` | `08_results_story.py`, `dashboard_queries.sql` | [README](databricks/08_dashboard_results_story/README.md) |

**Other folders:**

- `tools/` holds the download scripts for the secondary data.
- `data/secondary/` holds the downloaded secondary files with their manifests.
- `tests_local/` holds the local test runner and evidence logs.
- `docs/phase3/` holds:
  - [the 17 improvement areas tracker](docs/phase3/improvement_areas_tracker.md)
  - [design decisions and dead ends](docs/phase3/design_decisions_and_dead_ends.md)
  - [team contributions](docs/phase3/team_contributions.md)
- `presentation/` holds our final slides (`Phase3_Presentation_Final.pptx`).
- `docs/phase2/README_phase2.md` is our Phase 2 README, kept for reference.
- The Phase 1 and Phase 2 work is unchanged in `src/`, `notebooks/`, `figures/`, `results/`, `research_plan.md` and `phase2_report.md`.

## Prerequisites

- A Databricks Free Edition workspace (one account; teammates are added as workspace users, see below).
- The DiB-25 CSV from Zenodo (`data.csv`, 820,011,561 bytes, SHA256 `fd3aa9b14c366b9a3759a0e3c99741e0f665f10cc01abee25920a9ae5ed24445`).
- A Foundation Model serving endpoint for `ai_query()`. Free Edition lists pay-per-token endpoints on the **Serving** page.
- Python packages inside Databricks: only `cvss==3.6`, installed by `%pip` in stage 04. Everything else comes with serverless.
- For re-downloading the secondary data on a laptop: Python 3.10 or later, standard library only.

## Run order

1. Upload `data.csv` to `/Volumes/workspace/bronze/raw_files/`. Stage 01 creates the volume if it is missing.
2. Run `01_bronze_ingest`, then `02_silver_clean`, then `03_gold_build`.
3. Upload the five files in `data/secondary/` to `/Volumes/workspace/bronze/raw_files/secondary/`. To refresh them, rerun the two scripts in `tools/`.
4. Run `04_secondary_data`, then `05_modeling`.
5. Run `06_ai_query` with `sample_size = 200`. If the sample results are good, run it again with `full_run = yes`.
6. Run `07_uc1_real_burden_and_triage` and `07_uc2_maintenance_risk`.
7. Run `08_results_story`, then build the dashboard from `dashboard_queries.sql` (steps in the stage 08 README).

Every notebook reads only tables made by earlier stages, rebuilds its own outputs, and prints a summary at the end. To connect the repo in Databricks, open **Workspace**, click **Create > Git folder**, and paste the repo URL. The notebooks then run straight from the repo.

## Team access to Databricks

We use **one** Databricks Free Edition workspace for the team. The owner invites the other two members under **Settings > Workspace admin > Identity and access > Users**. Each member then runs notebooks under their own login, and the run history shows who ran what. Code changes go through GitHub, not by editing the same notebook at the same time. We never put passwords or tokens in notebooks, logs or GitHub.

## Main findings

The Cargo share in finding 1 and findings 4, 5, 6 and 7 are confirmed by the figures from our Databricks run (`docs/figures/Databricks/`). The other counts come from the same notebooks in our local test.

1. **Much of the recorded burden is not what it looks like.**
   - 12,331 of npm's 15,052 packages appear only because of malware reports.
   - Only **197 of 2,735 Cargo rows** are advisories that OSV lists for that crate. The rest are mostly advisories about same-named packages in other ecosystems.
   - Across all ecosystems, OSV confirms 857,225 of 884,137 rows. It shows 15,415 rows as wrong links and cannot check 11,497.
2. **Recorded scores are trustworthy, zeros are not.**
   - Non-zero scores equal the OSV CVSS score in 99.95% of 8,498 comparable advisories.
   - A zero means different things per ecosystem: mostly malware reports in npm and RubyGems, mostly unscored PYSEC advisories in PyPI.
3. **Fixes usually come out before the public advisory.** Of 9,685 confirmed advisory-package pairs with a dated fix, 59.9% of fixes came out up to a year before the advisory and only 12.0% more than 7 days after. Another 18.9% came out over a year before; these are mostly old bugs that were written up later (for example, a 2006 CherryPy fix with a 2022 advisory).
4. **After cleaning, npm's concentration halves.** The top 1% of npm packages hold 52.4% of affected versions in the raw rows but 28.2% of confirmed vulnerabilities. PyPI hardly changes (15.9% to 15.1%).
5. **The advisory text predicts severity, but the model ages.** Random forest reaches test PR-AUC 0.855 in Databricks (keyword rule 0.764, majority class 0.584). In the local test it dropped to about 0.70 on advisories from 2024 on.
6. **146 widely used packages look unmaintained.** For 28 of them the highest stable release is still affected or no fix exists (for example xlsx, xmldom, tree-kill). See [use case 2](databricks/07_use_cases/README.md#use-case-2).
7. **An LLM labels weakness types far better than keywords.** With `ai_query()` on `databricks-meta-llama-3-3-70b-instruct`, prompt v2 agrees with the CWE-based reference category 91% of the time and v3 90%, against 63% for our keyword rule. We use v2 because it always returns valid structured output. For severity, our trained model beat the LLM (F1 0.706 against 0.675 on the same 200 rows). See [stage 06](databricks/06_ai_query/README.md).

## Limitations

- DiB-25 has no dependency edges, so we cannot separate direct from transitive exposure (supporting question 4).
- DiB-25 has no dates. We use the latest OSV publication date among our advisories (2025-02-26) as the snapshot date. Registry data is live, so a later download can include newer releases. Our "at the snapshot" measures only count releases up to that date.
- Usage numbers differ by registry and do not exist for PyPI. We compare usage only within an ecosystem.
- 568 of our 24,586 advisory IDs are not in the OSV archives we used, so their rows cannot be checked. Most are CVE IDs and distribution advisories.

## Use of AI assistance

We used an AI assistant for styling of the documentation to run local logic tests. We ran every notebook in our Databricks workspace ourselves, checked the results, and changed three notebooks so they work on Serverless (stages 01, 05 and 06; each README explains the change). Numbers marked as local test come from the local run and were not re-checked separately in Databricks. We are responsible for the final work. Details of who did what are in [team contributions](docs/phase3/team_contributions.md).
