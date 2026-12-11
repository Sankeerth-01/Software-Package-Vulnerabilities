# 07 Use cases

> **Status: run in our Databricks workspace.** Both notebooks ran on Databricks Free Edition (Serverless) and wrote the `gold.uc1_*` and `gold.uc2_*` tables used by dashboard pages 1 to 3. The detailed numbers below come from our local PySpark test on 2026-12-06 (log: `tests_local/evidence/local_test_07_use_cases_2026-12-06.log`); the ones also shown in our Databricks figures are listed under "Results from our Databricks run".

Two notebooks turn the Gold tables into answers that a team could act on:

| Notebook | Use case | Main output |
| --- | --- | --- |
| `07_uc1_real_burden_and_triage.py` | [Use case 1: Real burden and triage](#use-case-1) | `gold.uc1_triage_list` |
| `07_uc2_maintenance_risk.py` | [Use case 2: Maintenance risk](#use-case-2) | `gold.uc2_watchlist` |

**Run after:** `03_gold_build`, `04_secondary_data`, `05_modeling` and (optionally) `06_ai_query`.

**Used by:** `08_dashboard_results_story`.

Widget: `catalog` (default `workspace`). Both notebooks rebuild only their own `uc1_*` or `uc2_*` tables, so a rerun is safe.

---

<a id="use-case-1"></a>

## Use case 1: How much of the recorded burden is real, and which unscored advisories need attention first?

### The question

1. When we remove malware reports, wrong ecosystem links, duplicates and rows that list the fixed version as affected, how much of the vulnerability burden in DiB-25 is left, and does the ranking of ecosystems and packages change?
2. Among confirmed advisories with no score, which should a reviewer look at first?

### Why it matters

Phase 2 ranked packages and ecosystems on the raw rows. A security team that does the same would chase noise:

- malware reports are not vulnerabilities in a package people use
- a Python advisory linked to a Rust crate with the same name is a wrong link
- a score of 0 usually means "not scored", not "safe"

### Data used

| Source | Table | What it adds |
| --- | --- | --- |
| DiB-25 (primary) checked with OSV (secondary) | `gold.associations_validated` (stage 04) | all 884,137 cleaned package-version-advisory rows from `silver.associations`, each with `osv_status` and `version_check` |
| OSV (secondary) | `gold.advisory_enriched` (stage 04) | OSV CVSS score, GitHub severity label, reason a score is zero |
| Spark ML | `gold.severity_predictions` (stage 05) | chance that an unscored advisory is High/Critical |
| ai_query (optional) | `gold.ai_vuln_type` (stage 06) | weakness type for each advisory |

### Analysis steps

1. **Composition.** Every Silver row gets one label: confirmed vulnerability, malware report, wrong link, not checkable (advisory not in OSV) or fixed version listed as affected (`gold.uc1_record_composition`).
2. **Burden before and after.** Top 1% share, top 10% share and Gini of affected versions per package, for all rows (the Phase 2 view) and for confirmed vulnerabilities only (`gold.uc1_burden_before_after`).
3. **Ecosystem shares** of the confirmed burden and of confirmed High/Critical rows.
4. **Top packages** after cleaning (`gold.uc1_top_packages_validated`), with one removed example per reason.
5. **Why scores are zero** (`gold.uc1_zero_score_reasons`).
6. **Triage list** (`gold.uc1_triage_list`): priority = `p_high × log(1 + affected versions)`. We check the ranking against OSV severity, which the model never saw.
7. **High/Critical by weakness type** (`gold.uc1_high_critical_by_type`). The category comes from ai_query when stage 06 has run; otherwise from GitHub CWE IDs. Dry-run rows are labelled "DRY RUN keyword stub (not an ai_query result)".

### Findings (local test)

**What the rows really are:**

| Ecosystem | Confirmed vulnerability | Malware report | Wrong link | Not checkable | Fixed version listed as affected |
| --- | --- | --- | --- | --- | --- |
| npm | 341,676 (91.1%) | 17,223 (4.6%) | 11,509 (3.1%) | 1,584 (0.4%) | 3,134 (0.8%) |
| PyPI | 440,544 (98.1%) | 42 | 438 (0.1%) | 7,900 (1.8%) | 42 |
| RubyGems | 53,529 (93.4%) | 884 (1.5%) | 1,467 (2.6%) | 1,421 (2.5%) | 9 |
| Cargo | 197 (7.2%) | 5 | 1,941 (71.0%) | 592 (21.6%) | 0 |

In total, 835,946 of 884,137 rows (94.6%) are confirmed vulnerabilities.

**Burden before → after:**

| Ecosystem | Packages | Top 1% share | Gini |
| --- | --- | --- | --- |
| npm | 15,052 → 2,515 | 52.4% → 28.2% | 0.89 → 0.80 |
| RubyGems | 1,233 → 356 | 21.3% → 10.0% | 0.82 → 0.60 |
| PyPI | 1,148 → 1,063 | 15.9% → 15.1% | 0.67 → 0.65 |
| Cargo | 150 → 37 | 12.0% → 33.7% | 0.60 → 0.68 |

- npm's extreme concentration came mostly from 12,336 one-version malware packages in the tail.
- PyPI hardly changes, so its burden was real all along.
- Cargo goes the other way only because 37 crates remain. We do not draw conclusions from Cargo.
- Of all confirmed High/Critical rows, 49.3% are npm and 44.6% are PyPI.

**Zero scores:**

- PyPI: 2,540 of 2,867 zero-score advisories have no severity anywhere in OSV.
- npm: 12,336 of 13,229 are malware reports, which never get a CVSS score.

**Triage list:**

- 3,714 confirmed vulnerability advisories have no score.
- OSV has a severity for 1,173 of them, so we can check the ranking on those:
  - ROC-AUC: 0.712
  - share that are High/Critical in OSV: 91% of the model's top 100, against 46% of all 1,173
  - agreement at the 0.5 cut-off: 50%
- So the ranking is useful, but the yes/no answer is not. We present it as a ranked list for a reviewer.

### Limitations

- OSV is our reference, so advisories missing from OSV are "not checkable", not "wrong".
- 354,188 confirmed npm rows come from version ranges. For those we confirm the package and advisory, not each version.
- The triage check covers only the 1,173 advisories with an OSV severity.

### Practical value and how it would be used

- A security team reads `gold.uc1_triage_list` from the top and reviews down. Each row says why the score is zero and what OSV says, if anything.
- A dependency scanner can filter on `in_validated_scope` in `gold.associations_validated`, so it never shows malware reports or wrong links as vulnerabilities.
- Researchers who compare ecosystems should use the "confirmed vulnerabilities only" view. The raw view overstates npm's concentration.

---

<a id="use-case-2"></a>

## Use case 2: Which widely used vulnerable packages look unmaintained, and do releases warn us before advisories?

### The question

1. Among packages with a confirmed vulnerability, which are widely used but not maintained at the snapshot date (2025-02-26)?
2. Is the highest stable release at the snapshot still affected?
3. Were fixes released before the advisory was published, and do release patterns change just before an advisory?

### Why it matters

- A maintained package gets a fix. A widely used package that nobody maintains can only be fixed by its users replacing it.
- If fixes usually come before advisories, the risk is less "waiting for a fix" and more "packages that will never ship one".

### Data used

| Source | Table | What it adds |
| --- | --- | --- |
| DiB-25 + OSV | `gold.associations_validated` | confirmed vulnerable versions |
| Registries (secondary) | `silver.registry_versions` | 634,893 release dates |
| Registries (secondary) | `gold.package_profile_enriched` | dependents, downloads, deprecation, days since last release |
| OSV + registries | `gold.fix_release_timing` (stage 04) | release date of the first fixed version per advisory and package |
| Spark ML | `gold.package_clusters`, `gold.next_year_predictions` (stage 05) | package groups and next-year advisory forecast |

### Definitions

- **Widely used:** top 25% of the ecosystem by dependents (npm search API, rubygems.org reverse dependencies, crates.io). Downloads are used only where dependents are missing.
- **Not maintained:** no release in the two years before the snapshot, or deprecated by the registry.
- **Highest stable release at the snapshot:** the highest version number (only digits and dots, plus PyPI `.post`) released on or before the snapshot. Pre-releases count only if a package has nothing else.
- **Tier 1 (act now):** the highest stable release is still affected, or an advisory has no fixed version in OSV.
- **Tier 2 (plan a replacement):** a fixed release exists, but there has been no release for two years.

### Findings (local test)

**Coverage:**

- 3,971 packages have a confirmed vulnerability.
- Almost all were found in their registry: npm 2,514 of 2,515, PyPI 1,061 of 1,063, RubyGems 355 of 356, Cargo 37 of 37.
- PyPI publishes no usage numbers, so PyPI packages cannot be ranked by usage.

**Highest stable release still affected at the snapshot:**

| Ecosystem | Share | Share if inactive 2 years |
| --- | --- | --- |
| npm | 27.1% (681 of 2,514) | 43.3% |
| PyPI | 20.6% | 57.0% |
| RubyGems | 16.6% | 45.8% |
| Cargo | 2.7% | 0% |

**Watchlist: 146 packages**

- **Tier 1 (28):** 27 npm and 1 RubyGems. Examples: xlsx, xmldom, tree-kill, lodash.set, mockjs, html-minifier, safe-eval, bootstrap-sass (RubyGems).
- **Tier 2 (118):** 108 npm and 10 RubyGems. Examples: lodash, js-yaml, minimist, shelljs, morgan, jszip, mysql, json5.
- 37 of the 146 released again after the snapshot (the registries are live), so the list should be refreshed regularly.
- 84 of the 146 fall in the "small, abandoned, severe" cluster from stage 05.

**Fix timing (12,141 confirmed advisory-package pairs):**

Of the 9,685 pairs with a dated fix:

| When the fix came out | Pairs | Share |
| --- | --- | --- |
| Up to a year before the advisory | 5,805 | 59.9% |
| Over a year before the advisory | 1,832 | 18.9% |
| Within 7 days after | 882 | 9.1% |
| More than 7 days after | 1,166 | 12.0% |

- A fix more than a year before the advisory almost always means an old bug was written up later, for example a 2006 CherryPy fix with a 2022 GitHub advisory. We split these out so they do not look like early warnings.
- 1,939 pairs have no fixed version in OSV (31% of npm pairs), and 517 fixed versions were not found in the registry.

**Release burst:**

- In the 30 days before an advisory, packages release 1.2 to 1.5 times their usual pace (median ratio per ecosystem).
- The pace is above normal in 56% to 61% of pairs.
- This is a weak signal on its own.

**Next-year forecast (stage 05, task C):**

- Of the model's top 20 packages, 75% got a new confirmed advisory in 2024.
- The simple rule "most advisories so far" gets 55%.
- The base rate is 8%.

### Limitations

- Dependents and downloads are today's numbers (December 2026), not the numbers at the snapshot.
- PyPI cannot enter the watchlist because pypi.org has no usage numbers.
- "Not maintained" is measured by releases. A project can be maintained without releasing.
- Deprecation flags are also today's, so they may include deprecations after the snapshot.
- Within a year, we cannot tell a quiet fix before disclosure from an advisory that was simply published late.

### Practical value and how it would be used

- **Tier 1:** a team that finds one of these in its dependencies should replace it now. Upgrading does not help.
- **Tier 2:** safe after upgrading, but the next advisory may never get a fix, so plan a replacement.
- Funders and registry security teams can use the list to find widely used packages that need a new maintainer.
- The forecast can be refreshed each year to decide where to look first.

---

## What we tried and changed

| What | Why we changed it |
| --- | --- |
| The first watchlist put every widely used, inactive package in one list, including fixed ones such as minimist | Most were safe after an upgrade. We split the list into two tiers. |
| The "latest version" was the most recent upload | Projects also publish fixes for old version lines: minimist 0.2.4 came out after 1.2.8. Now we use the highest stable version. This moved npm's "latest still affected" from 39.8% to 27.1%. |
| We skipped deprecated versions when picking the latest version | The deprecation flags are today's. Whole lines deprecated after the snapshot pushed us back to old versions (e.g. strapi 2.0.2 from 2016). We stopped using them for this. |
| "Fix released before the advisory" included fixes from 2006 for 2022 advisories | We split out fixes more than a year before the advisory as "advisory added later". |
| Rows where DiB-25 lists the fixed version as affected were counted as vulnerable | We label them separately (3,185 vulnerability rows; 3,134 in npm) and keep them out of the confirmed scope. |

## Results from our Databricks run

Ran in our Databricks Free Edition workspace on Serverless compute in December 2026. Both notebooks wrote their Gold tables, which feed dashboard pages 1 to 3. These results appear in our Databricks story figures and match the local test:

- Record composition per ecosystem (figure `docs/figures/Databricks/01_record_composition.png`), including Cargo's 7% confirmed rows.
- Top 1% share before and after validation (`03_top1pct_before_after.png`): npm 52% to 28%.
- Fix release timing per ecosystem (`07_fix_timing.png`).
- The maintenance watchlist (`gold.uc2_watchlist`): **146 packages**, 28 in tier 1 (act now: no fixed release) and 118 in tier 2 (plan replacement: fixed but unmaintained).
- Share of watchlist-candidate packages inactive for two years (`08_inactive_share.png`): npm 59%, RubyGems 33%, PyPI 25%, Cargo 5%.

The triage ranking uses the random forest from stage 05, which moved slightly in Databricks (PR-AUC 0.855 against 0.849 locally), so the triage-list numbers above are from the local test.
