# 04 Secondary data: OSV advisory records and package registry release history

> **Status: run in our Databricks workspace.** The secondary files were downloaded on Dec 6, 2026, tested locally on our full data (see "Local logic test" below), then uploaded to our workspace volume and run on Databricks Free Edition (Serverless).

## What this stage does

It adds two real secondary sources to our primary DiB-25 data and joins them in Bronze, Silver and Gold:

| Source | Where it comes from | What it adds | Join key |
| --- | --- | --- | --- |
| **OSV advisory records** | OSV.dev bulk export, `https://storage.googleapis.com/osv-vulnerabilities/<ecosystem>/all.zip` for npm, PyPI, crates.io and RubyGems (CC-BY 4.0, see [osv.dev](https://osv.dev)) | Publication date, aliases (CVE), CVSS vectors, GitHub severity label, CWE IDs, the exact packages each advisory affects, fixed versions | `vuln_id` = OSV `id` |
| **Package registries** | Official APIs: `registry.npmjs.org`, `pypi.org/pypi/<name>/json`, `crates.io/api/v1`, `rubygems.org/api/v1` | The release date of every version, yanked/deprecated flags, downloads and dependents (where the registry publishes them) | ecosystem + package name (+ version) |

## Why these sources

- **OSV** answers questions the primary data cannot:
  - Is this advisory really about this package?
  - Is a 0 score a malware report, an unscored advisory, or a real 0?
  - When was the advisory published?

  This is what use case 1 is built on. It also gives evidence for areas 1, 9, 10 and 12.
- **Registry history** gives release dates for the versions in DiB-25, plus usage numbers. Use case 2 needs both. They also cover:
  - area 13: widely used, unmaintained packages
  - area 14: version changes before advisories
  - area 15: extra release data, including the six months before each advisory

## How we got the files (done once, outside Databricks)

Databricks Free Edition only allows outbound internet to some trusted sites, so we downloaded on a laptop and uploaded the files to a volume.

```bash
# from the repo root, Python 3.10+, standard library only
python tools/fetch_osv_records.py --ids data/secondary/our_advisory_ids.csv --out data/secondary --download-dir /tmp/osv_zips
python tools/fetch_registry_metadata.py --packages data/secondary/our_non_malware_packages.csv --out data/secondary --cache /tmp/registry_cache.jsonl --workers 16
```

- `our_advisory_ids.csv` holds the 26,640 advisory-ecosystem pairs in our Gold `advisory_profile` (24,586 distinct advisory IDs). OSV has records for 24,018 of those IDs.
- `our_non_malware_packages.csv` holds the 4,412 packages that have at least one vulnerability advisory.

  | Ecosystem | Packages |
  | --- | --- |
  | npm | 2,721 |
  | pypi | 1,119 |
  | rubygems | 427 |
  | cargo | 145 |

- The registry script respects rate limits: crates.io gets 1 request a second, as its policy asks. It also sends a plain user agent that names the project.
- It keeps a cache, so an interrupted run resumes where it stopped.
- The manifests record download times, URLs, file sizes and SHA256 hashes.

**Upload:**

1. In **Catalog**, open `workspace` > `bronze` > `raw_files`.
2. Click **Create directory** and name it `secondary`.
3. Upload these five files from `data/secondary/`:
   - `osv_records.jsonl.gz`
   - `osv_manifest.json`
   - `registry_packages.csv.gz`
   - `registry_versions.csv.gz`
   - `registry_manifest.json`

## Inputs and outputs

Inputs:

- `silver.associations` (stage 02)
- `gold.advisory_profile` and `gold.package_profile` (stage 03)
- the five files above

Outputs:

| Layer | Table | Grain | Contents |
| --- | --- | --- | --- |
| Bronze | `osv_records_raw` | advisory | Original OSV JSON text, retrieval time |
| Bronze | `registry_packages_raw`, `registry_versions_raw` | package; package + version | Registry files as text |
| Silver | `osv_advisories` | advisory | Parsed dates, aliases, CVE, CVSS vectors and scores (computed with the `cvss` library), GitHub label, CWE IDs |
| Silver | `osv_affected` | advisory + affected package | OSV ecosystem, package, listed versions, fixed versions, normalised name key |
| Silver | `registry_versions`, `registry_packages` | package + version; package | Typed release dates, flags, usage |
| Gold | `associations_validated` | same as Silver (884,137 rows) | `osv_status` (confirmed / package_not_listed / advisory_not_in_osv), `version_check`, `in_validated_scope` |
| Gold | `advisory_enriched` | ecosystem + advisory | Gold advisory profile + OSV fields + `zero_score_explanation` |
| Gold | `package_profile_enriched` | ecosystem + package | Gold package profile + releases before the snapshot, releases in the 180 days before it, days since last release, inactive for 2 years, usage |
| Gold | `fix_release_timing` | confirmed advisory + package | First fixed version's release date vs advisory publication, releases 30/180 days before and 180 days after |
| Gold | `secondary_match_report` | source + measure + ecosystem | Match rates |
| Gold | `ecosystem_summary_validated` | ecosystem | Summary on confirmed vulnerabilities only |

**How the tables line up:**

- **Snapshot date.** DiB-25 has no dates. We use the latest OSV publication date among our advisories, 2025-02-26, as the snapshot date. Registry measures "at the time" only count releases on or before that date.
- **Package names.** PyPI treats `-`, `_` and `.` as the same and ignores case. crates.io treats `-` and `_` as the same. We compare names through a normalised key built with these rules.
- **Row count.** A check stops the notebook if the OSV join adds or drops any association row.

## Local logic test (before the Databricks run)

Executed the notebook on local PySpark 4.0.1 against our full Silver and Gold tables and the downloaded files. It took 34 seconds. Log: [`tests_local/evidence/local_test_04_secondary_2026-12-06.log`](../../tests_local/evidence/local_test_04_secondary_2026-12-06.log).

**Match rates**

| Source | Measure | cargo | npm | pypi | rubygems |
| --- | --- | --- | --- | --- | --- |
| OSV | advisory IDs found | 940 / 1,017 (92.4%) | 16,632 / 16,847 (98.7%) | 6,502 / 6,815 (95.4%) | 1,856 / 1,961 (94.7%) |
| OSV | association rows confirmed | **197 / 2,735 (7.2%)** | 362,014 / 375,126 (96.5%) | 440,600 / 448,966 (98.1%) | 54,414 / 57,310 (95.0%) |
| Registry | packages found | 141 / 145 | 2,720 / 2,721 | 1,116 / 1,119 | 422 / 427 |
| Registry | affected versions with a release date | 693 / 707 (98.0%) | 178,325 / 195,515 (91.2%) | 62,483 / 63,879 (97.8%) | 18,068 / 19,183 (94.2%) |

**Association rows by OSV status:**

| Status | Rows |
| --- | --- |
| confirmed | 857,225 |
| package not listed (wrong link) | 15,415 |
| advisory not in OSV | 11,497 |

**What we learned**

1. **Most of Cargo is not Cargo (area 9).** Only 197 of the 2,735 Cargo rows (37 crates, 44 advisories) are advisories that OSV lists for that crate. Another 1,941 rows link an advisory about a *different* ecosystem's package to a crate with the same name. Examples:
   - crate `bleach` is linked to `PYSEC-2020-340`, which OSV lists only for PyPI `bleach`
   - crate `bootstrap` is linked to GHSA advisories for NuGet `bootstrap` and npm `bootstrap-sass`
   - crate `brotli` is linked to a .NET runtime advisory

   Some of these names do not exist on crates.io at all: `langchain`, `werkzeug`, `flower`, `faye` and `piccolo` all return 404. Cargo's low numbers in Phase 2 are partly real (fewer advisories) and partly a data error that makes Cargo look bigger than it is.
2. **Our scores are the OSV CVSS scores.** For the 8,498 advisory-ecosystem pairs where both have a score, 99.95% are equal and the correlation is 1.0. So a score above 0 can be trusted.
3. **Zero scores have different causes (area 1).** In npm, 12,336 of 13,229 zero-score pairs are malware reports. In PyPI, 2,540 of 2,867 are advisories with no severity in OSV, mostly PYSEC. Across ecosystems, 1,171 have a GitHub severity label but no CVSS vector. These are the ones a model or ai_query can help with.
4. **Fixes usually come out before the advisory (area 14).** We compare the release date of the first fixed version (from OSV) with the date the advisory was published. Of 12,141 confirmed advisory-package pairs, 9,685 have a dated fix:

   | Ecosystem | Over a year before | Up to a year before | Within 7 days after | More than 7 days after | No fix in OSV | Fix not in registry |
   | --- | --- | --- | --- | --- | --- | --- |
   | npm | 561 | 1,614 | 245 | 92 | 1,194 | 113 |
   | pypi | 921 | 3,821 | 514 | 1,051 | 666 | 384 |
   | rubygems | 347 | 340 | 109 | 22 | 77 | 20 |
   | cargo | 3 | 30 | 14 | 1 | 2 | 0 |

   - 59.9% of dated fixes came out up to a year before the advisory, and only 12.0% more than 7 days after.
   - 18.9% came out **over a year** before. These are mostly old bugs that GitHub wrote up later: for example, CherryPy's fix is from 2006 and its GitHub advisory from 2022. We split them into their own group so they are not read as early warnings. RubyGems has the most of these (38% of its pairs).
5. **The name-based Silver label was right where it could decide.** Every row labelled `mismatch` in stage 02 is confirmed by OSV as not listed (6,063) or not checkable (120). OSV also found 9,352 more wrong links among the rows Silver could not decide.
6. **DiB-25 sometimes lists the fixed version as affected.** For 3,187 confirmed rows (3,136 in npm), the version in DiB-25 is the version OSV gives as the fix. Example: npm `esbuild` 0.25.0 is listed for GHSA-67mh-4wv8-2f99, but 0.25.0 is the release that fixed it. `version_check = 'is_the_fixed_version'` marks these rows, and they are kept out of `in_validated_scope`. Two of them are malware reports, so 3,185 vulnerability rows are affected.
7. **Most npm rows can only be checked at the package level.** OSV describes most npm advisories with version ranges, not version lists. For 354,188 confirmed npm rows we can confirm the package and advisory, but not each version (`version_check = 'ranges_only'`).

## What we tried and what did not work

- **OSV API and deps.dev API.** We first planned to query `api.osv.dev` per advisory and `api.deps.dev` for dependents. Both were blocked from our download machine's network, so we switched to OSV's public bulk export (one zip per ecosystem) and the official registry APIs. The bulk export is also more reproducible, because the zips are hashed in the manifest.
- **npm download counts API** (`api.npmjs.org`) was also blocked. We use the npm search API, which returns monthly downloads and dependents in one call. It found 2,172 of 2,720 npm packages. The rest did not appear in the top 5 search results, so their usage is empty. This is a limitation.
- **PyPI has no usage numbers** on pypi.org. PyPI packages are left out of usage rankings and kept in every other analysis.
- **The first registry run crashed after 3,750 packages.** For unpublished packages, npm's `time` map contains a dictionary instead of a date. We now skip non-date values, catch per-package errors, and cache every finished lookup so a rerun resumes.
- **The first run was also slow.** All workers waited on the crates.io limit of 1 request per second. Each registry now has its own thread pool, and the full run takes about 5 minutes.
- **Fixed versions counted as affected.** Our first version check only asked "is this version listed by OSV?". It missed rows where DiB-25 gives the fixing release itself. We now compare each version with OSV's fixed versions first.
- **Old fixes looked like early warnings.** At first, every fix before the advisory went into one group, and 79% of fixes looked "early". Many were fixes from 2006 to 2015 for advisories written in 2022. We added the "over a year before" group.
- **Spark `element_at` on an empty array** fails under ANSI mode, the Databricks default. Advisories with no aliases or no CVSS vector hit this. We use `try_element_at`, which returns NULL.

## How to run it

1. Upload the five files (see above).
2. Open `04_secondary_data.py` and attach **Serverless**. The first cell installs the `cvss` library with `%pip`.
3. Leave `secondary_dir` blank and click **Run all**.
4. Copy the "04 Secondary data summary" printed at the end into our team chat.

Depends on: `02_silver_clean` and `03_gold_build`. Next stages: `05_modeling`, `06_ai_query` and `07_use_cases`.

## Results from our Databricks run

Ran in our Databricks Free Edition workspace on Serverless compute in December 2026. We uploaded the five files from `data/secondary/` to `/Volumes/workspace/bronze/raw_files/secondary/` and ran the notebook. It created the OSV and registry tables and `gold.secondary_match_report` (dashboard page 4).

Our Databricks story figures match the local test:

- Record composition (`docs/figures/Databricks/01_record_composition.png`): only 7% of Cargo rows are confirmed Cargo advisories, 22% cannot be checked and 71% are wrong links. npm is 91% confirmed, PyPI 98% and RubyGems 93%.
- Zero-score reasons (`04_zero_score_reasons.png`): 93% of npm zero scores are malware reports, 89% of PyPI zero scores have no severity in OSV, and RubyGems is 69% malware reports and 23% label only.
