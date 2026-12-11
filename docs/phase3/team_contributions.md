# Team contributions (Phase 3)


## Members

| Member 
| Manik Kashikar 
| Praveen Kumar
| Sankeerth Reddy

## What we did

Data engineering · Notebooks 01–04
- Why Bronze keeps everything as text. We wanted to be able to trace every result back to the original CSV. If Spark guessed the data types during import, it could change a version string or a score before we had a chance to check it. We kept the original text in Bronze and converted fields in Silver.
- Cleaning and the 27,142 duplicates. We trimmed extra spaces, lowercased the ecosystem names, standardized line breaks, and checked that severity scores were numbers between 0 and 10. We kept recorded zeros separate from missing scores. We removed 27,142 exact copies, all from RubyGems, which took us from 911,279 rows to 884,137. If the same advisory affected two different versions, we kept both rows.
- Why we labelled questionable records. We tagged malware reports, suspected wrong links, and records we couldn’t verify. That let us show how much those records changed the results. For example, npm’s top 1% of packages accounted for 52.4% of affected versions before validation and 28.2% afterward.
- How we checked Cargo with OSV. We looked up each advisory in the Open Source Vulnerabilities database and checked whether it listed the same package in the same ecosystem. Only 197 of 2,735 Cargo rows passed that check. Another 1,941 pointed to the wrong package. For example, a Python advisory for bleach had been attached to a Rust crate with the same name.
- Why February 26, 2025. DiB-25 has no snapshot date of its own, so we used February 26, 2025, the latest OSV publication date among our advisories. When we asked what release was available at that point, we counted only releases published by that date. 
Models · Notebook 05
- Why we grouped the split by CVE. One vulnerability can appear under several advisory IDs. We kept records with the same CVE together in our 70% training, 10% validation, and 20% test split. If there was no CVE, we used the advisory ID. This kept the model from getting test credit for a vulnerability it had already seen.
- Why we used PR-AUC. A security analyst starts at the top of the review list. Precision tells us how many advisories we flag really are High or Critical. Recall tells us how many of all the High or Critical advisories we catch. PR-AUC summarizes that trade-off as we move down the list.
- Why the keyword rule’s 0.764 was misleading. The rule gives every advisory either a 0 or a 1, so everything in each group is tied. Drawing a curve between those few points makes the score look better than the rule’s ability to put individual advisories in order.
- Why we chose random forest. It had the best validation PR-AUC at 0.841, so we chose it before checking the test set, where it scored 0.855. Logistic regression did better at a fixed yes-or-no cutoff, but our goal was to decide which advisories someone should read first.
- What the time split showed. When we trained on advisories published before 2024 and tested on advisories from 2024 onward, random forest’s PR-AUC fell from 0.855 to 0.702. That gives us a more realistic sense of how well the ranking holds up on newer reports.
- Why we picked three clusters. Four clusters had the best silhouette score, 0.384, and three came close at 0.379. Our rule was to pick the smallest number within 0.02 of the best score. Three also gave us groups we could explain in terms of release activity and severity.
- What Task C’s feature importance means. To predict which packages would get a published advisory in 2024, the model relied most on how many advisories a package already had and how recently the last one appeared. Recent release activity also helped. One possible explanation is that active packages get more scrutiny. These results alone can’t tell us whether releasing more often causes vulnerabilities.
ai_query · Notebook 06
- How the prompts changed. In V1, we asked an open question about the weakness type. Only 1 of 20 answers exactly matched one of our labels. In V2, we gave the model 12 choices so we could compare answers consistently. In V3, we asked for structured JSON so we could also capture the attack vector, whether user interaction was needed, and a short summary. For the final top-100 triage list, we used V2 because we only needed the category and it used fewer tokens.
- How we judged the answers. We tested 200 advisories where reviewers’ Common Weakness Enumeration (CWE) IDs mapped to one of our categories. The keyword rule matched that reference 63% of the time, V2 matched 90.5%, and V3 matched 90.0%. We also ran V3 twice on 30 advisories. It gave the same category on all 30. That last check tells us how consistently it answered a repeated question.
- What it cost and what failed. The sample experiments took about 700 model calls. We cached the answers to avoid paying for repeat calls and left the full run of roughly 9,500 descriptions for future work. We recorded call counts but no dollar total. Our first structured-output format failed, so we switched to a strict JSON schema and tested it on one row first. The LLM also did worse at judging severity than our trained model, with F1 scores of 0.675 and 0.706, respectively.
Use cases · Notebooks 07–08
- Use case 1 helps security analysts decide what to review first. We ranked 3,714 confirmed advisories with a recorded score of zero. Among the 1,173 we could check against an OSV severity label, 92 of the top 100 were High or Critical, compared with 46% across the whole checked group. That gives an analyst with limited time a concrete place to start.
- Use case 2 helps teams decide which dependencies to upgrade or replace. We found 146 widely used packages that had gone two years without a release or were marked deprecated. The watchlist helps a team decide which dependencies need attention first.
- How the tiers work. We put 28 packages in Tier 1 for immediate review because their highest stable release at the snapshot was still affected, or OSV had no recorded fix for an advisory. The 118 packages in Tier 2 had a recorded fix but still showed signs of inactivity or deprecation. For those, a team can check whether it has upgraded to the fixed release and plan for longer-term maintenance.
- What we still can’t answer. We don’t know how much exposure comes from packages an application installs directly and how much it inherits through other dependencies, because DiB-25 doesn’t contain those links. We also don’t know whether Tier 1 packages will keep receiving advisories without fixes. And with only 37 confirmed Cargo crates, we’d be cautious about drawing conclusions for the whole Rust ecosystem.

## Use of AI assistance

We used an AI assistant (Claude) during Phase 3. It:

- Helped better understand the structure and features of Databricks interface.
- was used for the understanding of new data sources that we used in our project
- Was used to map our dataset package vulnerabilities with the CWE database to enhance our ML model.

The AI did not run anything in our Databricks workspace and did not push to GitHub.

We, the team:

- reviewed and ran the notebooks in Databricks
- checked the results
- made the final decisions
- are responsible for the submitted work