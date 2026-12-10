# Team contributions (Phase 3)

> **To be filled in and confirmed by each member.** We only write down work that really happened. Each person edits their own row and signs it off with their initials and the date. Nothing below is filled in for anyone.

## Members

| Member | Main areas (confirmed by the member) | Notebooks run in Databricks (date) | Reviews done (what, date) | Presentation part | Sign-off |
| --- | --- | --- | --- | --- | --- |
| Manik Kashikar | | | | | |
| Praveen Kumar | | | | | |
| Sankeerth Reddy | | | | | |

## What each member should be able to explain

Everyone must be ready to answer questions on any part. Each person should know these points well:

- **Data engineering (01 to 04):**
  - why Bronze keeps everything as text
  - the cleaning rules and the 27,142 duplicates
  - why labelling beats deleting
  - how the OSV check works and what it found for Cargo
  - the snapshot date
- **Models (05):**
  - the grouped split by CVE and why
  - why PR-AUC
  - why the keyword rule's PR-AUC is too high
  - why random forest was chosen
  - the time-split drop
  - why we picked k = 3
  - what task C's feature importance means
- **ai_query (06):**
  - the three prompt versions and why each changed
  - how we judged the answers (CWE reference, keyword baseline, repeat agreement)
  - what it cost and what failed
- **Use cases (07, 08):**
  - who would use each one and what decision it supports
  - the watchlist tiers
  - what is still unanswered

## Use of AI assistance

We used an AI assistant (Claude, by Anthropic) during Phase 3. It:

- reviewed our Phase 2 repo
- drafted the Databricks notebooks, the download scripts in `tools/`, the READMEs, these docs and the slides
- ran local logic tests of the notebooks on PySpark with our full data (logs in `tests_local/evidence/`)

The AI did not run anything in our Databricks workspace and did not push to GitHub.

We, the team:

- reviewed and ran the notebooks in Databricks (to be confirmed above)
- checked the results
- made the final decisions
- are responsible for the submitted work

Every number in the final README and slides must come from a saved notebook output.
