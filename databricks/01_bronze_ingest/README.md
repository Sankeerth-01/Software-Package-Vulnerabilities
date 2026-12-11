# 01 Bronze ingest

> **Status: run in our Databricks workspace.** We ran this notebook on Databricks Free Edition (Serverless). Every later stage, the story figures and the dashboard read from the Bronze table it creates. The local logic test further down was our check before the Databricks run.

## What this stage does

It loads the original DiB-25 CSV into Databricks without changing it. Every later stage reads this Bronze table, so we check here that the table is exactly our Phase 2 source.

## Why it is needed

Phase 3 asks us to rebuild the project on Databricks. If Bronze differed from the file we analysed in Phase 2, none of our Phase 2 numbers could be compared with Phase 3. Keeping the raw text untouched also lets us trace any later row back to the CSV.

## Input

| Item | Value |
| --- | --- |
| Source | DiB-25, [Zenodo record 15432733 version 3](https://zenodo.org/records/15432733), DOI `10.5281/zenodo.15432733` |
| File | `data.csv` from the DiB-25 archive (`data/data.csv`) |
| Size | 820,011,561 bytes |
| SHA256 | `fd3aa9b14c366b9a3759a0e3c99741e0f665f10cc01abee25920a9ae5ed24445` |
| Records | 911,279 |
| Columns | `package_name, package_manager, version_name, vuln_id, vuln_impact, vuln_description` |

The CSV is too large for GitHub, so it is not in the repo. We upload it from a team member's computer. If it has to be downloaded again, the steps are in [`data/raw/README.md`](../../data/raw/README.md).

## Outputs

| Table | Grain | Contents |
| --- | --- | --- |
| `workspace.bronze.associations_raw` | One row per CSV record | The six source columns as text, plus `source_row` (position in the file), `_source_file`, `_ingested_at` |
| `workspace.bronze.ingest_log` | One row per run | Run time, file size, SHA256, row count, number of checks passed, Spark version |
| Volume `workspace.bronze.raw_files` | Files | The uploaded `data.csv` |

## How it works

1. Create the schemas `bronze`, `silver` and `gold` and the volume `bronze.raw_files` (only if they do not exist).
2. We upload `data.csv` to the volume by hand (Catalog > workspace > bronze > Volumes > raw_files > **Upload to this volume**).
3. Check the file size and SHA256. The notebook stops if the hash is wrong.
4. Read the CSV with Spark using an explicit all-text schema, `multiLine` for descriptions with line breaks, and `FAILFAST` so a broken record stops the run instead of being dropped.
5. Number the records in file order (`source_row`) and save the Delta table.
6. Check the table against the Phase 2 profile: row count, column names, rows per ecosystem and exact distinct counts for all six columns.
7. Show one real record per ecosystem with an explanation of each field, and append a row to the ingest log.

## What we tried and decided

- **All columns as text.** Letting Spark guess types would turn `vuln_impact` into a number and could change version strings. We keep the raw text in Bronze and parse it in Silver, the same as Phase 2.
- **`multiLine` reading.** Some descriptions contain line breaks inside quotes. Without `multiLine`, those records would be split.
- **Row numbers.** `monotonically_increasing_id()` alone gives gaps between partitions. We turn it into a gap-free `row_number()` and check that `source_row` runs from 1 to 911,279.
- **No overwrite by default.** The widget `overwrite_bronze` is `no`, so rerunning the notebook does not replace an existing Bronze table by accident.

## How to run it

1. In Databricks, open our Git folder (or import `01_bronze_ingest.py` with **Workspace > Import**).
2. Attach **Serverless** compute.
3. Run cells 1 and 2, then upload `data.csv` to the `raw_files` volume.
4. Run the remaining cells top to bottom (**Run all** works after the upload).
5. Copy the "01 Bronze summary" printed at the end into our team chat.

Depends on: nothing. Next stage: [`02_silver_clean`](../02_silver_clean/README.md).

## Checks and expected results

| Check | Expected |
| --- | --- |
| File size | 820,011,561 bytes |
| SHA256 | `fd3aa9b1...5ed24445` |
| Bronze rows | 911,279 |
| Rows per ecosystem | cargo 2,735, npm 375,126, pypi 448,966, rubygems 84,452 |
| Distinct values | package_name 17,153, package_manager 4, version_name 86,436, vuln_id 24,586, vuln_impact 78, vuln_description 21,706 |
| `source_row` | 1 to 911,279 with no gaps |

## Local logic test (before the Databricks run)

we ran the notebook on local PySpark 4.0.1 against a CSV rebuilt from our Phase 2 processed Parquet ([`tests_local/make_fixture_from_processed.py`](../../tests_local/make_fixture_from_processed.py)). All 10 content checks passed. The file size check failed because the rebuilt file quotes text differently (819,172,157 bytes). Log: [`tests_local/evidence/local_logic_test_2026-12-05.log`](../../tests_local/evidence/local_logic_test_2026-12-05.log).

## Results from our Databricks run

Ran in our Databricks Free Edition workspace on Serverless compute in December 2026. It created `workspace.bronze.associations_raw` from `data.csv` in the volume `/Volumes/workspace/bronze/raw_files/`. Stages 02 to 08 all ran on this table.

**What did not work on Serverless and how we fixed it:** reading the hidden column `_metadata.file_path` did not work for us on Serverless. We now store the fixed source path (`SOURCE_FILE`) in `_source_file` with `F.lit(SOURCE_FILE)`. The column still records where each row came from.
