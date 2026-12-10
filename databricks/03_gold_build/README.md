# 03 Gold build

> **Status: run in our Databricks workspace.** We ran this notebook on Databricks Free Edition (Serverless). Before that, a local test on PySpark with our full data reproduced all 32 Phase 2 measures we compare (see "Local logic test" below).

## What this stage does

It turns the cleaned Silver rows into analysis-ready tables at three grains: advisory, package and ecosystem. It also computes the burden measures that Phase 2 feedback asked us to explain:

- concentration (top 1% and top 10% shares, Gini, Lorenz curve points)
- advisory count distributions
- every result in two scopes: **all records** (the Phase 2 view) and **vulnerabilities only** (malware reports removed)

## Why it is needed

Phase 2 found that a few packages hold most of the affected versions. The feedback asked us to:

- explain why results are uneven (area 10)
- quantify the share of the burden held by packages and ecosystems (area 11)
- analyse advisory counts more deeply (area 12)

Gold gives each of these one table with a clear grain. Stage 04 then adds secondary data to the same tables, and stages 05 to 08 read from them.

## Inputs

`workspace.silver.associations` from [`02_silver_clean`](../02_silver_clean/README.md). It has 884,137 rows.

## Outputs

| Table | Grain (key) | Contents |
| --- | --- | --- |
| `gold.advisory_profile` | ecosystem + advisory ID | Advisory source, record type, score, reach (versions and packages), worst link check, description, example package, severity band |
| `gold.package_profile` | ecosystem + package | Affected versions, advisory counts split by record type, high/critical advisory count, highest score, zero-score share, mismatch rows, `only_malware` flag |
| `gold.burden_shares` | ecosystem + package | Rank in ecosystem, share of ecosystem and all-ecosystem affected versions, share of high/critical rows, cumulative share, top 1% and top 10% flags |
| `gold.lorenz_points` | scope + ecosystem + point (1 to 100) | Lorenz curve points for charts |
| `gold.ecosystem_summary` | scope + ecosystem | Rows, packages, versions, advisories, % high/critical by row and by advisory, % zero, reach and versions per package, top 1% and top 10% shares, Gini, Spearman correlation between advisories and versions |
| `gold.advisory_count_distribution` | scope + ecosystem + bucket | How many packages have 1, 2, 3-5, 6-10, 11-20, 21-50 or 51+ advisories |
| `gold.phase2_reconciliation` | ecosystem + measure | Phase 2 value, Phase 3 value, match flag |

## Feature definitions

- `affected_versions`: the number of distinct vulnerable versions of a package that we observe. This is the Phase 2 burden measure.
- `reach_versions`: the number of distinct versions an advisory affects within one ecosystem.
- `high_critical_rows`: the number of associations with a recorded score of 7 or more.
- `top 1%`: the first `ceil(1% × packages)` packages ranked by `affected_versions`, the same rule as Phase 2.
- `gini`: 0 means every package carries the same burden; 1 means one package carries all of it.

## What we tried and what did not work

- **Our first Gini function failed.** It ordered by `value_col` after we had renamed that column to `v`, so Spark could not find the column. We fixed it to order by `v` and `package_name`. The package name breaks ties, so the result is the same on every run.
- **Spearman correlation.** Spark has no rank-correlation function with tie handling for our case. We compute average ranks with window functions and then a Pearson correlation on the ranks. On our data this matches the Phase 2 values.
- **One scope or two.** We first planned to drop malware reports. Instead we keep both scopes side by side, because the difference between them is itself a finding: npm's high/critical share by advisory is 13.65% with all records and 50.99% without malware reports.

## How to run it

1. Make sure `02_silver_clean` finished and its checks passed.
2. Open `03_gold_build.py`, attach **Serverless**, and click **Run all**. Gold tables are rebuilt each time from Silver.
3. Check that the last cell prints "Phase 2 reconciliation: 32 of 32 measures match", then copy the summary into our team chat.

Depends on: `02_silver_clean`. Next stages: `04_secondary_data` and `05_modeling`.

## Local logic test (before the Databricks run)

On Dec 6, 2026, the AI assistant (Claude) ran the notebook for us on local PySpark 4.0.1. The input was the Silver table built from our full data. Log: [`tests_local/evidence/local_test_03_gold_2026-12-06.log`](../../tests_local/evidence/local_test_03_gold_2026-12-06.log).

- The run took 30 seconds and matched all 32 of 32 Phase 2 measures.
- Row counts: `advisory_profile` 26,640; `package_profile` 17,583; `lorenz_points` 800; `ecosystem_summary` 8.

**Vulnerabilities only vs all records:**

| Ecosystem | Packages (all → vuln only) | % high/critical by advisory (all → vuln only) | Median advisory reach (all → vuln only) |
| --- | --- | --- | --- |
| cargo | 150 → 145 | 31.86 → 32.02 | 1 → 1 |
| npm | 15,052 → 2,721 | 13.65 → 50.99 | 1 → 13 |
| pypi | 1,148 → 1,119 | 30.24 → 30.37 | 36 → 36.5 |
| rubygems | 1,233 → 427 | 23.56 → 40.00 | 2 → 22 |

Removing malware reports leaves npm with 2,721 packages instead of 15,052, and its share of high/critical advisories rises from 13.65% to 50.99%. A malware report affects one version of one package and has a score of 0, so these reports made npm look like it had many small, low-severity problems.

**Top packages by affected versions (all records):**

| Ecosystem | Package | Affected versions | Advisories |
| --- | --- | --- | --- |
| npm | rsshub | 4,909 | 6 |
| pypi | cg | 1,420 | 1 |
| rubygems | actionpack | 482 | 69 |
| cargo | aliyundrive-webdav | 57 | 1 |

Many of the "top" packages owe their rank to a single advisory that covers all their versions, as with `cg`, `firebase` and `gatsby`. Stage 04 checks whether each of these links is real.

## Results from our Databricks run

Ran in our Databricks Free Edition workspace on Serverless compute in December 2026. It created the Gold tables listed above, including `gold.burden_shares`, `gold.lorenz_points` and `gold.phase2_reconciliation`. The Lorenz curves (`docs/figures/Databricks/02_lorenz_confirmed.png`) and the top 1% shares (`03_top1pct_before_after.png`) from our Databricks run are identical to the local test: npm 52% of affected versions in all records against 28% of confirmed vulnerabilities, RubyGems 21% against 10%, PyPI 16% against 15% and Cargo 12% against 34%. In Databricks, **32 of 32** measures in `gold.phase2_reconciliation` match Phase 2. The notebook ran without changes on Serverless.
