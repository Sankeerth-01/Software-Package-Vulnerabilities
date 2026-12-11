# 02 Silver clean

> **Status: run in our Databricks workspace.** We ran this notebook on Databricks Free Edition (Serverless). Its logic was first tested locally on a rebuilt copy of the CSV, where it reproduced every Phase 2 cleaning count (see "Local logic test" below).

## What this stage does

It turns the raw Bronze records into clean, typed and validated rows. We port our Phase 2 DuckDB cleaning rules to PySpark, prove they give the same counts, and add two new labels from our Phase 3 review: **malware reports** and **advisories linked to the wrong ecosystem**.

## Why it is needed

Phase 2 feedback asked for a clearer cleaning process (improvement area 1): missing values, duplicates, inconsistent records, scores, and checks before and after cleaning. Our Phase 3 review also found that most npm records are malware reports and that some advisories are attached to packages in the wrong ecosystem. Both change how the Phase 2 results should be read, so they are labelled here, before any analysis.

## Input

`workspace.bronze.associations_raw` from [`01_bronze_ingest`](../01_bronze_ingest/README.md) (911,279 rows, all text).

## Outputs

| Table | Grain | Contents |
| --- | --- | --- |
| `workspace.silver.associations` | One row per distinct cleaned record (ecosystem, package, version, advisory and payload) | Cleaned fields, `severity_score`, `score_status`, `severity_band`, key hashes, `source_multiplicity`, `first_source_row`, `payload_conflict`, `advisory_source`, `record_type`, `advisory_home_ecosystem`, `ecosystem_link_check`. Partitioned by `package_manager`. |
| `workspace.silver.quarantine` | One row per rejected record | Records with a missing identifier or unknown ecosystem, with the reason |
| `workspace.silver.column_profile` | One row per column and stage | Nulls, blanks, outer spaces, carriage returns, distinct values and text length, before and after cleaning |
| `workspace.silver.quality_checks` | One row per check | Check name, expected value, observed value, pass or fail |
| `workspace.silver.duplicate_examples` | 20 rows | Real examples of the exact duplicates we removed |

## Cleaning rules

| Step | Rule | Why |
| --- | --- | --- |
| Identifiers | Trim spaces at both ends of package name, ecosystem, version and advisory ID. Lowercase only the ecosystem. | Names, versions and advisory IDs are case-sensitive in their registries, so we keep their case. |
| Descriptions | Turn `\r\n` and `\r` into `\n`. | The same text should compare as equal. |
| Scores | Parse `vuln_impact` as a number. `score_status` = valid, zero, missing, not a number, or out of range. | A recorded 0 is kept as 0 and never treated as safe or as missing. We do not fill in scores. |
| Bands | Zero recorded; Low above 0 and below 4; Medium 4 to below 7; High 7 to below 9; Critical 9 to 10. | Same bands as Phase 2. |
| Quarantine | Missing package, version or advisory ID, or an ecosystem outside npm, pypi, cargo and rubygems. | Such rows cannot be joined or counted correctly. |
| Exact duplicates | Rows whose whole cleaned record matches are merged into one, keeping `source_multiplicity` and `first_source_row`. | Repeated copies would inflate counts. Provenance stays traceable. |
| Key conflicts | Same ecosystem, package, version and advisory but a different score or description: keep both and flag `payload_conflict`. | We should not choose one version of the facts silently. |
| Record type (new) | `MAL-` advisory IDs become `malicious_package_report`. Everything else is `vulnerability_advisory`. | Malware reports are a different kind of record, and every one has a score of 0. |
| Ecosystem link check (new) | Advisory databases that belong to one ecosystem (PYSEC = PyPI, RUSTSEC = Cargo, HSEC = Haskell, RSEC = R, DSA/DLA = Debian, UBUNTU/USN = Ubuntu) must match the package's ecosystem. Otherwise the row is `mismatch`. Multi-ecosystem sources (GHSA, CVE, OSV, MAL) are `needs_osv_check` until `04_secondary_data` checks them against OSV. | A PYSEC advisory on a Cargo crate cannot be correct. We flag these rows and do not delete them, so results can be shown with and without them. |

## What we tried and what did not work

- **Deduplicating by advisory ID only (Phase 2 dead end, kept).** 10,860 advisory IDs affect more than one version. Removing rows by advisory ID would erase real affected versions, so we only remove exact copies of the whole record.
- **First-rows sampling (Phase 2 dead end, kept).** The CSV is ordered by ecosystem, so the first 250,000 rows are 100% npm. Silver always works on the full data.
- **Map lookup for the home ecosystem.** A Spark map lookup on a missing key can raise an error when ANSI SQL mode is on, which is the default in Spark 4. We switched to a `CASE WHEN` chain that returns NULL for unknown sources.
- **Dropping mismatched rows.** We decided against it at this stage. Some links may be valid if a project publishes the same package in two ecosystems, so the final decision comes after the OSV check in stage 04.

## How to run it

1. Make sure `01_bronze_ingest` has finished and all its checks passed.
2. Open `02_silver_clean.py` in Databricks and attach **Serverless** compute.
3. Click **Run all**. Silver tables are rebuilt each time. This is safe because they are derived only from Bronze.
4. Copy the "02 Silver summary" printed at the end into our team chat.

Depends on: `01_bronze_ingest`. Next stages: `03_gold_build` and `04_secondary_data`.

## Checks and expected results

| Check | Expected (Phase 2) |
| --- | --- |
| Raw rows | 911,279 |
| Rows kept | 884,137 |
| Exact duplicates removed | 27,142 (all in RubyGems) |
| Quarantined | 0 |
| Raw rows = kept copies + quarantined | 911,279 |
| Conflicting key groups | 0 |
| Score status | valid 665,288, zero 218,849 |
| Rows kept per ecosystem | cargo 2,735, npm 375,126, pypi 448,966, rubygems 57,310 |

## Local logic test (before the Databricks run)

we exectuted the Bronze and Silver together on local PySpark 4.0.1 against a CSV rebuilt from our Phase 2 processed Parquet. All 12 Silver checks passed. Log: [`tests_local/evidence/local_logic_test_2026-12-05.log`](../../tests_local/evidence/local_logic_test_2026-12-05.log). The test also produced these tables, which our Databricks run should reproduce:

**Record type by ecosystem**

| Ecosystem | Record type | Rows | Advisory IDs | Packages | % zero score |
| --- | --- | --- | --- | --- | --- |
| cargo | malicious_package_report | 5 | 5 | 5 | 100.0 |
| cargo | vulnerability_advisory | 2,730 | 1,012 | 145 | 23.5 |
| npm | malicious_package_report | 17,223 | 12,336 | 12,336 | 100.0 |
| npm | vulnerability_advisory | 357,903 | 4,511 | 2,721 | 13.2 |
| pypi | malicious_package_report | 42 | 29 | 29 | 100.0 |
| pypi | vulnerability_advisory | 448,924 | 6,786 | 1,119 | 30.3 |
| rubygems | malicious_package_report | 884 | 806 | 806 | 100.0 |
| rubygems | vulnerability_advisory | 56,426 | 1,155 | 427 | 29.8 |

**Ecosystem link check (all ecosystems)**: 164,145 rows consistent, 6,183 rows mismatch, 713,809 rows needing the OSV check (of which 18,154 are malware reports).

**Real examples**
- Exact duplicates: RubyGems `nokogiri` 1.14.0 with advisory `GHSA-r95h-9x8f-r3f7` appears 11 times in the CSV. 9,242 RubyGems records had extra copies, 27,142 copies in total.
- Wrong-ecosystem link: Cargo crate `bleach` 0.1.1 is linked to `PYSEC-2020-27`, which describes Mozilla Bleach, a Python library. Cargo `celery` 0.2.0 is linked to `PYSEC-2021-858` about the Python package celery.

## Results from our Databricks run

Ran in our Databricks Free Edition workspace on Serverless compute in December 2026. It created `silver.associations`, `silver.quarantine`, `silver.column_profile` and `silver.quality_checks`. The record composition in our Databricks story figure (`docs/figures/Databricks/01_record_composition.png`), which is built on these Silver labels, is identical to the local test. All **12 of 12** checks in `silver.quality_checks` passed in Databricks. The notebook ran without changes on Serverless.
