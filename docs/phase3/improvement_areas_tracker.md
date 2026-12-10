# Phase 3: the 17 improvement areas from Phase 2 feedback

**Status values:**

- **Done (local)**: implemented and checked with our full data on local PySpark.
- **Done (Databricks)**: confirmed in our workspace.
- **Pending**: needs our Databricks run or a team action.

Each row names the tables, files and slides that hold the evidence. All stages ran in our Databricks workspace. Key results come from the local test (Dec 6, 2026); the ones shown in our Databricks figures (`docs/figures/Databricks/`) were confirmed there.

| # | Area | What we did | Evidence (table / file / slide) | Key result | Status |
| --- | --- | --- | --- | --- | --- |
| 1 | Data cleaning (-5) | Profiled every column before and after cleaning. Documented each rule with its reason. Kept zero scores separate from missing. Removed only exact duplicates and kept their provenance. Labelled malware reports and wrong-ecosystem links. Explained every zero score with OSV. | `silver.column_profile`, `silver.quality_checks`, `silver.duplicate_examples`, `silver.quarantine`, `gold.uc1_zero_score_reasons`; [02 README](../../databricks/02_silver_clean/README.md); [04 README](../../databricks/04_secondary_data/README.md) | 911,279 raw → 884,137 kept (27,142 exact RubyGems copies, 0 quarantined); 12/12 checks pass. Non-zero scores equal OSV CVSS in 99.95% of 8,498 advisories. | Done (Databricks) |
| 2 | Dead ends and design decisions (-2) | One log of every failed approach and every choice, with reasons and alternatives. | [design_decisions_and_dead_ends.md](design_decisions_and_dead_ends.md); "What we tried" in every stage README | 23 dead ends and 14 decisions recorded | Done (Databricks) |
| 3 | Clearer use cases | Two use cases, each with a question, users, data, models, findings and limits | [07 README](../../databricks/07_use_cases/README.md) | UC1 real burden and triage; UC2 maintenance risk | Done (Databricks) |
| 4 | Practical application | Each use case says who uses it and what decision it supports, with an output table they can act on | `gold.uc1_triage_list`, `gold.uc2_watchlist`; 07 README "How it would be used" | Triage list of 3,714 unscored confirmed advisories; watchlist of 146 packages in two tiers | Done (Databricks) |
| 5 | Example records | Real rows shown with field meanings | 01 README (schema and sample); 02 README (duplicate and wrong-link examples); slides "Meet the data" | e.g. `nokogiri` 1.14.0 × 11 copies; cargo `bleach` → PYSEC advisory for the Python library | Done (Databricks) |
| 6 | Real package examples | Top packages per ecosystem with their advisories; watchlist packages by name | `gold.uc1_top_packages_validated`, `gold.uc2_watchlist`, `gold.uc2_latest_version_affected` | `xlsx`, `xmldom`, `minimist`, `lodash`, `rsshub`, `langchain`, `actionpack` | Done (Databricks) |
| 7 | More graphs | 8 story figures plus a 4-page dashboard with 17 datasets, one colour per ecosystem, checked for colour-blind separation | `08_results_story.py`, `dashboard_queries.sql`, `/Volumes/workspace/gold/figures/` | Figures 01–08 | Done (Databricks): 8 figures and a 4-page dashboard |
| 8 | More practical examples | Every finding is paired with a named package or advisory | 04, 05 and 07 READMEs; slides | e.g. the watchlist names each package with its usage, advisories and last release | Done (Databricks) |
| 9 | Cargo analysis | Checked every Cargo row against OSV and crates.io | `gold.uc1_record_composition`, `gold.associations_validated`, `silver.registry_packages`; 04 README finding 1 | Only 197 of 2,735 Cargo rows (37 crates) are confirmed Cargo advisories. 1,941 rows link other ecosystems' advisories to same-named crates. 4 linked "crates" (`langchain`, `werkzeug`, ...) do not exist on crates.io. | Done (Databricks) |
| 10 | Uneven distributions | Lorenz curves and Gini before and after removing noise; advisory reach explains the big packages | `gold.uc1_burden_before_after`, `gold.lorenz_points`, `gold.ecosystem_summary`; figures 02–03 | npm top 1% share 52.4% → 28.2% after cleaning, Gini 0.89 → 0.80; RubyGems 21.3% → 10.0%. Much of the Phase 2 concentration came from malware reports. | Done (Databricks) |
| 11 | Vulnerability burden % | Share of affected versions and high/critical rows per package and per ecosystem | `gold.burden_shares`, `gold.uc1_burden_before_after`, UC1 section 2 | npm holds 68% of confirmed affected versions (175,181 of 256,179) and 49% of confirmed High/Critical rows; full table in UC1 | Done (Databricks) |
| 12 | Advisory counts | Distributions of advisories per package and of reach per advisory, in both scopes | `gold.advisory_count_distribution`, `gold.ecosystem_summary` | 95.8% of npm packages have exactly 1 advisory with all records; median reach goes from 1 to 13 versions when malware reports are removed | Done (Databricks) |
| 13 | Unsupported but widely used | Registry usage + last release date → watchlist, split by whether a fixed release exists | `gold.uc2_watchlist`, `gold.package_profile_enriched`, cluster 2 in `gold.cluster_profiles` | 146 widely used, unmaintained, vulnerable packages (npm 135, RubyGems 11); 28 in tier 1, where the highest stable release is still affected or no fix exists | Done (Databricks) |
| 14 | Version changes before warnings | Fixed-version release date vs advisory publication; release bursts in the 30 days before | `gold.fix_release_timing`, `gold.uc2_fix_timing_summary`, `gold.uc2_release_burst`; figure 07 | Of 9,685 dated fixes, 60% came out up to a year before the advisory, 19% over a year before (old bugs written up later) and 12% more than 7 days after; release pace before advisories is 1.2× to 1.5× normal (median) | Done (Databricks) |
| 15 | Additional release data | Release history for 4,399 packages (634,893 versions), including the 180 days before the snapshot and around each advisory | `silver.registry_versions`, `data/secondary/registry_manifest.json` | 91–98% of affected versions have a release date | Done (Databricks) |
| 16 | Apache Spark | All processing is in Spark on Databricks serverless: multiline CSV read, window functions, partitioned Delta tables, broadcast joins, Spark ML pipelines | Every notebook; timings printed in each summary | Local times on 4 cores: 01 27 s, 02 65 s, 03 30 s, 04 34 s, 05 234 s | Done (Databricks); the clustering comparison uses scikit-learn on Serverless (stage 05 README) |
| 17 | Stronger findings | Every claim has a number, a table and a check; the story notebook checks quoted numbers against tables | `gold.story_checks`, 08 README | 6/6 story checks pass | Done (Databricks) |
## What still needs the team

- [x] Run stages 01 to 08 in our Databricks workspace and add the Databricks results to the READMEs.
- [x] Run `06_ai_query` against a real endpoint (prompt comparison done; full labelling is a next step).
- [x] Build the dashboard (export in stage 08).
- [ ] Each member confirms their own entries in [team_contributions.md](team_contributions.md).
- [ ] Give the instructor and TA access to the repo and the workspace.
