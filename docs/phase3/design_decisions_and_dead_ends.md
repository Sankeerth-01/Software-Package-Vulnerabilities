# Design decisions and dead ends

This log answers improvement area 2. It lists every approach that failed and every important choice, with the reason and the alternatives we considered. Stage READMEs repeat the entries that belong to them under "What we tried and what did not work".

## Dead ends

| # | Stage | What we tried | What went wrong | What we did instead |
| --- | --- | --- | --- | --- |
| D1 | 02 (from Phase 2) | Remove duplicates by advisory ID | 10,860 advisory IDs affect more than one version, so this would erase real affected versions | Remove only exact copies of the whole cleaned record, and keep `source_multiplicity` |
| D2 | 02 (from Phase 2) | Analyse the first 250,000 rows as a sample | The CSV is sorted by ecosystem, so these rows are 100% npm | Always work on the full data in Spark |
| D3 | 02 | Spark map lookup to find an advisory database's home ecosystem | Spark 4 and Databricks use ANSI mode, so a missing key can raise an error | A `CASE WHEN` chain that returns NULL for unknown sources |
| D4 | 02 | Delete rows whose advisory source belongs to another ecosystem | Some links might be valid, and deleting hides the size of the problem | Label the rows (`ecosystem_link_check`) and decide after the OSV check in stage 04 |
| D5 | 03 | Gini function ordered by the original column name after renaming it | `UNRESOLVED_COLUMN` error | Order by the renamed column and the package name. The package name makes ties stable. |
| D6 | 04 | Query `api.osv.dev` per advisory and `api.deps.dev` for dependents | Both were blocked from our download machine's network. Free Edition also limits outbound internet. | OSV's public bulk export (one zip per ecosystem, hashed in the manifest) and the registries' own APIs |
| D7 | 04 | npm download counts from `api.npmjs.org` | Blocked | The npm search API, which returns monthly downloads and dependents. It covers 2,172 of 2,720 npm packages; the rest have no usage value. |
| D8 | 04 | First registry download run | Crashed after 3,750 of 4,412 packages: for unpublished npm packages, the `time` map holds a dictionary, not a date | Skip non-date values, catch errors per package, and keep a resume cache |
| D9 | 04 | One shared thread pool for all registries | Every worker ended up waiting on crates.io's limit of 1 request a second, so the run crawled | One pool per registry. The full run then took about 5 minutes. |
| D10 | 04 | `element_at(array, 1)` to take the first CVE alias, CVSS vector or CWE | Fails under ANSI mode when the array is empty | `try_element_at`, which returns NULL |
| D11 | 05 | Choose the severity model by accuracy | With 58% positives, a model that always says "High" looks good | Choose by validation PR-AUC (ranking quality) |
| D12 | 05 | Compare the keyword rule with the models on PR-AUC | A 0/1 rule has only two points on its PR curve, so its PR-AUC (0.764) is too high | Compare baselines on macro F1 and ROC-AUC as well. Every model beats the rule on both. |
| D13 | 05 | Bisecting k-means | Lower silhouette than k-means at every k from 3 to 8 | K-means |
| D14 | 05 | Clustering on primary-data features only | Higher silhouette (0.60), but the groups only split packages by size, and silhouettes from different feature sets cannot be compared | Add registry features (release activity, age), which separate maintained from abandoned packages |
| D15 | 05 and 07 | Use the severity model's yes/no answer on zero-score advisories | Checked against OSV, its precision is close to the share of High/Critical advisories | Use the model's ranking (probability), and report ROC-AUC and top-100 precision |
| D16 | 06 | Evaluate ai_query on rows of `advisory_enriched` | The same advisory appears under several ecosystems (often wrong links), so the sample contained the same text up to 4 times | One row per advisory, keeping the ecosystem OSV confirms |
| D17 | 06 | `localCheckpoint()` so the endpoint is called only once per row | Not reliable on serverless compute | Write each experiment's answers to a `gold.ai_cache_<version>` table and read it back |
| D18 | 07 | Watchlist = widely used and no release for two years | It flagged packages such as `minimist` whose current version line already has the fix. Being quiet is not the same as being unsafe. | Two tiers: tier 1 when no fixed release exists (the newest release is still affected, or OSV lists no fix), tier 2 when a fix exists but the package is unmaintained |
| D19 | Phase 1 question 4 | Measure direct vs transitive exposure | DiB-25 has no dependency edges, and resolving dependency graphs for 4,400 packages needs deps.dev, which was blocked | Reported as an open question. Registry "dependents" counts give a first, partial view of reach. |
| D20 | 04 | Version check that only asked "does OSV list this version?" | It missed rows where DiB-25 gives the fixing release itself as affected (npm `esbuild` 0.25.0 for GHSA-67mh-4wv8-2f99) | Compare each version with OSV's fixed versions first. 3,187 confirmed rows (3,185 vulnerability rows, 3,134 in npm) are labelled `is_the_fixed_version` and kept out of the validated scope. |
| D21 | 04 and 07 | One group for every fix released before the advisory | 79% of fixes looked "early", but many were fixes from 2006 to 2015 for advisories written in 2022 | A separate group for fixes more than a year before the advisory ("advisory added later"): 18.9% of dated fixes |
| D22 | 07 | Latest version at the snapshot = the most recent upload | Projects publish fixes for older lines too: npm `minimist` 0.2.4 came out after 1.2.8, so minimist looked unfixed. Pre-releases and canary builds also counted as "latest". | The highest stable version released on or before the snapshot. npm's "latest still affected" fell from 39.8% to 27.1%, and minimist moved to tier 2. |
| D23 | 07 | Skip deprecated or yanked versions when picking the latest version | The flags are today's, not the snapshot's. Whole version lines deprecated later pushed us back to old releases (npm `strapi` 2.0.2 from 2016). | Do not use these flags for the latest version |

## Design decisions

| # | Decision | Alternatives we considered | Why we chose this |
| --- | --- | --- | --- |
| C1 | One Databricks Free Edition workspace for the team, with notebooks in a Git folder linked to our repo | One workspace per member | One set of tables and one dashboard to show. GitHub keeps each person's changes, and the workspace run history shows who ran what. |
| C2 | Bronze keeps every field as text and checks file size and SHA256 | Let Spark infer types | No silent changes to raw data. Type problems are handled and counted in Silver. |
| C3 | Keep recorded zero scores as 0. Never impute a score. | Treat 0 as missing, or fill it from a model | A 0 has several meanings (see `zero_score_explanation`). The model gives a separate probability and never overwrites the data. |
| C4 | Label noise instead of deleting it (malware reports, wrong links, not checkable). Report results in both scopes. | Filter in Silver | The difference between the scopes is itself a main finding (use case 1) |
| C5 | Snapshot date = latest OSV publication date among our advisories (2025-02-26) | The Zenodo upload date; today's date | DiB-25 has no dates. This is the latest date we can show the data knows about, and it keeps registry measures "as of the data". |
| C6 | OSV as the check for associations, with names normalised by each registry's rules | Trust the export; exact name matching | PyPI ignores case and treats `-_.` as the same; crates.io treats `-_` as the same. Exact matching would mark real links as wrong. |
| C7 | Grouped split by CVE alias for task A, plus a time split | Random row split | Prevents the same vulnerability under two IDs from leaking. The time split shows how the model ages. |
| C8 | Task C uses only data dated before 2024-01-01 | Use all data | A forecast must not see the future |
| C9 | k = smallest k within 0.02 of the best silhouette | The best k | Fewer groups are easier to explain and act on when the scores are almost equal |
| C10 | ai_query at temperature 0, with `failOnError => false`, `responseFormat` and a fixed label list. Test on 200 rows before the full run. | Free-text answers; full run first | Comparable, countable answers; failures do not stop a batch; the cost stays inside Free Edition limits |
| C11 | Judge ai_query against GitHub reviewers' CWE IDs and a keyword baseline | Read the answers by eye only | An independent reference and a cheap baseline show whether the LLM is worth its cost |
| C12 | Compare usage only within an ecosystem, and leave PyPI out of usage rankings | One usage scale for all | Registries measure usage differently, and PyPI publishes none |
| C13 | The story notebook checks every quoted number against the Gold tables (`gold.story_checks`) | Copy numbers by hand | Slides, README and dashboard must agree |
| C14 | One fixed colour per ecosystem in every chart, checked with a colour-blind palette checker | Default plot colours | Readers can follow an ecosystem across charts, and the charts work for colour-blind viewers |
