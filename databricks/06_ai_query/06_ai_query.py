# Databricks notebook source
# /// script
# [tool.databricks.environment]
# environment_version = "6"
# ///
# MAGIC %md
# MAGIC # 06 ai_query: label every advisory with its vulnerability type, and test the LLM as a severity judge
# MAGIC
# MAGIC **What our data was missing.** DiB-25 gives a score and a free-text description, but not *what kind* of weakness each advisory is
# MAGIC (cross-site scripting, ReDoS, prototype pollution, ...). OSV gives CWE weakness IDs for only some advisories. We use Databricks
# MAGIC `ai_query()` to read each description and return a structured label, check the labels against the CWE IDs that GitHub
# MAGIC reviewers assigned, and then use the labels in our use cases and dashboard.
# MAGIC
# MAGIC | Experiment | Question | How we judge quality |
# MAGIC | --- | --- | --- |
# MAGIC | A. Type extraction, prompts v1 to v3 | Can an LLM label the weakness type reliably? | Accuracy against GitHub CWE labels, share of invalid answers, repeat agreement |
# MAGIC | B. Zero-shot severity | Is the LLM better than our Spark ML model at spotting High/Critical advisories? | Same advisories as the 05 test set, same metrics |
# MAGIC | C. Plain-English package notes | Can it turn our Gold numbers into short notes for maintainers? | Every number in a note must match the table (checked by code) |
# MAGIC
# MAGIC **Inputs.** `gold.advisory_enriched` and `gold.associations_validated` (04), `gold.severity_test_predictions` (05).
# MAGIC **Outputs.** `gold.ai_runs` (every call's prompt version, output and error), `gold.ai_eval`, `gold.ai_vuln_type`,
# MAGIC `gold.ai_package_notes`.
# MAGIC
# MAGIC **Cost control.** Every experiment starts on a small sample (widget `sample_size`). The full labelling run only happens when
# MAGIC `full_run = yes`. Free Edition has a daily usage limit, so we run the full step once and keep its table.

# COMMAND ----------

import datetime
import json
import re
import time

from pyspark.sql import Window
from pyspark.sql import functions as F
from pyspark.sql import types as T

dbutils.widgets.text("catalog", "workspace", "Unity Catalog name")
dbutils.widgets.text("endpoint", "databricks-meta-llama-3-3-70b-instruct", "Model endpoint (copy from the Serving page)")
dbutils.widgets.text("sample_size", "200", "Rows per experiment")
dbutils.widgets.dropdown("full_run", "no", ["no", "yes"], "Label all advisories?")
dbutils.widgets.dropdown("dry_run", "no", ["no", "yes"], "Local test only: replace ai_query with a stub")

CATALOG = dbutils.widgets.get("catalog").strip()
ENDPOINT = dbutils.widgets.get("endpoint").strip()
SAMPLE = int(dbutils.widgets.get("sample_size"))
FULL_RUN = dbutils.widgets.get("full_run") == "yes"
DRY_RUN = dbutils.widgets.get("dry_run") == "yes"
G = f"{CATALOG}.gold"
SEED = 587
RUN_AT = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
if DRY_RUN:
    print("DRY RUN: ai_query is replaced by a keyword stub. Results are NOT LLM results and are labelled DRY_RUN.")
print("Endpoint:", ENDPOINT)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1. The label set and the reference answers
# MAGIC We use 11 categories that cover most advisories in package ecosystems. The reference answer for an advisory comes from its
# MAGIC GitHub-reviewed CWE IDs (from OSV), mapped to our categories with the table below. Advisories whose CWE maps to "Other"
# MAGIC are not used for accuracy, because "Other" is not a real type.

# COMMAND ----------

CATEGORIES = [
    "Cross-site scripting (XSS)", "Injection (SQL, command, code, template)", "Path traversal or file access",
    "Denial of service (including ReDoS)", "Prototype pollution", "Unsafe deserialization",
    "Authentication or authorization flaw", "Request forgery (CSRF or SSRF)", "Information exposure",
    "Memory safety", "Malicious package", "Other",
]
CWE_TO_CATEGORY = {
    **{c: CATEGORIES[0] for c in ["CWE-79", "CWE-80", "CWE-83", "CWE-87"]},
    **{c: CATEGORIES[1] for c in ["CWE-74", "CWE-77", "CWE-78", "CWE-89", "CWE-90", "CWE-91", "CWE-94", "CWE-95", "CWE-917", "CWE-1336", "CWE-943"]},
    **{c: CATEGORIES[2] for c in ["CWE-22", "CWE-23", "CWE-24", "CWE-29", "CWE-35", "CWE-36", "CWE-59", "CWE-73", "CWE-434"]},
    **{c: CATEGORIES[3] for c in ["CWE-400", "CWE-1333", "CWE-770", "CWE-674", "CWE-835", "CWE-834", "CWE-407", "CWE-409", "CWE-1050", "CWE-776"]},
    **{c: CATEGORIES[4] for c in ["CWE-1321", "CWE-915"]},
    **{c: CATEGORIES[5] for c in ["CWE-502"]},
    **{c: CATEGORIES[6] for c in ["CWE-287", "CWE-285", "CWE-862", "CWE-863", "CWE-284", "CWE-306", "CWE-639", "CWE-269", "CWE-290", "CWE-307", "CWE-288", "CWE-1390"]},
    **{c: CATEGORIES[7] for c in ["CWE-352", "CWE-918"]},
    **{c: CATEGORIES[8] for c in ["CWE-200", "CWE-201", "CWE-209", "CWE-532", "CWE-359", "CWE-312", "CWE-319", "CWE-538", "CWE-522"]},
    **{c: CATEGORIES[9] for c in ["CWE-119", "CWE-120", "CWE-122", "CWE-125", "CWE-787", "CWE-416", "CWE-476", "CWE-190", "CWE-191", "CWE-401", "CWE-415", "CWE-129", "CWE-131"]},
    **{c: CATEGORIES[10] for c in ["CWE-506", "CWE-912"]},
}
cwe_map = spark.createDataFrame(list(CWE_TO_CATEGORY.items()), "cwe string, reference_category string")

adv = (spark.table(f"{G}.advisory_enriched")
       .withColumn("description", F.substring(F.coalesce("vuln_description", "summary", F.lit("")), 1, 1500)))
reference = (adv.select("package_manager", "vuln_id", F.explode("cwe_ids").alias("cwe"))
             .join(cwe_map, "cwe").groupBy("package_manager", "vuln_id")
             .agg(F.first("reference_category").alias("reference_category"),
                  F.countDistinct("reference_category").alias("n_reference_categories")))
# One row per advisory: the same advisory can be linked to several ecosystems (often wrongly, see 04), and we must not
# test the model on the same text twice. We keep the ecosystem where OSV confirms the link, if any.
labelled = (adv.filter("record_type = 'vulnerability_advisory'").join(reference, ["package_manager", "vuln_id"])
            .filter("n_reference_categories = 1")
            .withColumn("r", F.row_number().over(Window.partitionBy("vuln_id")
                                                 .orderBy(F.desc_nulls_last("share_rows_confirmed"), "package_manager")))
            .filter("r = 1").drop("r"))
print("Vulnerability advisories:", adv.filter("record_type = 'vulnerability_advisory'").count())
print("...with exactly one reference category from GitHub CWE IDs:", labelled.count())
display(labelled.groupBy("reference_category").count().orderBy(F.desc("count")))

eval_sample = labelled.orderBy(F.xxhash64("vuln_id", F.lit(SEED))).limit(SAMPLE)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2. Helper: one place that calls `ai_query`
# MAGIC `failOnError => false` returns a struct with the answer and an error message, so one bad row does not stop the batch and we
# MAGIC can count failures. `temperature = 0` makes answers as repeatable as the endpoint allows.

# COMMAND ----------

KEYWORD_RULES = [
    (CATEGORIES[10], r"malicious|malware|typosquat|exfiltrat"),
    (CATEGORIES[4], r"prototype pollution|__proto__"),
    (CATEGORIES[0], r"cross[- ]site scripting|\bxss\b"),
    (CATEGORIES[7], r"cross[- ]site request forgery|\bcsrf\b|server[- ]side request forgery|\bssrf\b"),
    (CATEGORIES[5], r"deserializ|unpickl|pickle"),
    (CATEGORIES[1], r"injection|arbitrary code|code execution|\brce\b|\beval\b"),
    (CATEGORIES[2], r"path traversal|directory traversal|\.\./|arbitrary file|zip slip"),
    (CATEGORIES[3], r"denial of service|\bdos\b|redos|regular expression|resource exhaustion|infinite loop|memory exhaustion"),
    (CATEGORIES[9], r"buffer overflow|out-of-bounds|use after free|use-after-free|null pointer|memory corruption|overflow"),
    (CATEGORIES[6], r"authenticat|authoriz|access control|privilege|permission"),
    (CATEGORIES[8], r"information disclosure|exposure of|leak|sensitive information"),
]


def keyword_category(col):
    expr = None
    for category, pattern in KEYWORD_RULES:
        cond = F.lower(col).rlike(pattern)
        expr = F.when(cond, category) if expr is None else expr.when(cond, category)
    return expr.otherwise(CATEGORIES[11])


def call_ai(df, prompt_col, response_format=None, max_tokens=120, version="v?"):
    """Add ai_answer and ai_error columns. In dry-run mode, a keyword stub stands in for the endpoint."""
    started = time.perf_counter()
    if DRY_RUN:
        # The stub reads the description when there is one (experiments A and B); otherwise it returns a fixed note.
        stub = keyword_category(F.col("description")) if "description" in df.columns else F.lit("Stub note for the dry run.")
        if response_format:
            stub = F.to_json(F.struct(stub.alias("category"), F.lit("network").alias("attack_vector"),
                                      F.lit(False).alias("user_interaction_required"), F.lit("stub").alias("summary")))
        out = df.withColumn("ai_answer", stub).withColumn("ai_error", F.lit(None).cast("string"))
    else:
        options = f", modelParameters => named_struct('temperature', 0.0, 'max_tokens', {max_tokens}), failOnError => false"
        if response_format:
            options += f", responseFormat => '{response_format}'"
        out = df.withColumn("ai_raw", F.expr(f"ai_query('{ENDPOINT}', {prompt_col}{options})"))
        fields = [f.name for f in out.schema["ai_raw"].dataType.fields]  # e.g. ['response'/'result', 'errorMessage']
        answer_field = [f for f in fields if f.lower() != "errormessage"][0]
        out = (out.withColumn("ai_answer", F.col("ai_raw").getField(answer_field).cast("string"))
               .withColumn("ai_error", F.col("ai_raw").getField("errorMessage")).drop("ai_raw"))
    out = out.withColumn("prompt_version", F.lit(version + ("_DRY_RUN" if DRY_RUN else ""))) \
             .withColumn("endpoint", F.lit("stub" if DRY_RUN else ENDPOINT)).withColumn("run_at_utc", F.lit(RUN_AT))
    # Save the answers once and read them back, so later cells never call the endpoint again for the same rows.
    # (A table works on serverless compute; cache() and localCheckpoint() are not reliable there.)
    cache_table = f"{G}.ai_cache_" + re.sub(r"[^a-z0-9]+", "_", (version + ("_dry_run" if DRY_RUN else "")).lower()).strip("_")
    out.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(cache_table)
    out = spark.table(cache_table)
    n = out.count()
    print(f"{version}: {n} rows in {time.perf_counter() - started:.1f} s")
    return out


def save_run(df, columns):
    (df.select(*columns).write.mode("append").option("mergeSchema", "true").saveAsTable(f"{G}.ai_runs"))


eval_rows = []


def record_eval(experiment, version, metrics):
    for k, v in metrics.items():
        eval_rows.append((experiment, version + ("_DRY_RUN" if DRY_RUN else ""), k, float(v)))
    print(f"[{experiment}] {version}: " + ", ".join(f"{k}={v:.3f}" for k, v in metrics.items()))


def category_metrics(df, pred_col):
    valid = df.filter(F.col(pred_col).isin(CATEGORIES))
    n, n_valid = df.count(), valid.count()
    correct = valid.filter(F.col(pred_col) == F.col("reference_category")).count()
    per_class = []
    for c in CATEGORIES[:-1]:
        tp = valid.filter((F.col(pred_col) == c) & (F.col("reference_category") == c)).count()
        fp = valid.filter((F.col(pred_col) == c) & (F.col("reference_category") != c)).count()
        fn = df.filter((F.col("reference_category") == c) & (F.col(pred_col).isNull() | (F.col(pred_col) != c))).count()
        if tp + fn == 0:
            continue
        p = tp / (tp + fp) if tp + fp else 0.0
        r = tp / (tp + fn)
        per_class.append(2 * p * r / (p + r) if p + r else 0.0)
    return {"rows": n, "invalid_answer_rate": 1 - n_valid / max(n, 1), "accuracy": correct / max(n, 1),
            "macro_f1": sum(per_class) / max(len(per_class), 1)}

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Experiment A: vulnerability type, three prompt versions
# MAGIC **Baseline:** a keyword rule (regular expressions on the description). The LLM has to beat this to be worth its cost.

# COMMAND ----------

baseline = eval_sample.withColumn("kw_category", keyword_category(F.col("description")))
record_eval("A type", "keyword rule baseline", category_metrics(baseline, "kw_category"))

# COMMAND ----------

# MAGIC %md
# MAGIC **v1: open question.** "What type of vulnerability is this?" with no label list. We expected answers we could not compare,
# MAGIC and kept this version only to show why a fixed label list was needed. We run it on 20 rows.

# COMMAND ----------

v1_prompt = F.concat(F.lit("What type of security vulnerability is described below? Answer in a few words.\n\nAdvisory:\n"),
                     F.col("description"))
v1 = call_ai(eval_sample.limit(20).withColumn("prompt", v1_prompt), "prompt", max_tokens=40, version="v1")
save_run(v1, ["package_manager", "vuln_id", "prompt_version", "endpoint", "run_at_utc", "ai_answer", "ai_error"])
v1_eval = v1.withColumn("exact_label", F.col("ai_answer").isin(CATEGORIES))
print("v1 answers that exactly match one of our labels:", v1_eval.filter("exact_label").count(), "of", v1_eval.count())
display(v1.select("vuln_id", "reference_category", "ai_answer").limit(10))

# COMMAND ----------

# MAGIC %md
# MAGIC **v2: fixed label list.** The prompt lists the 12 labels and asks for the label only. We clean the answer (trim, drop a final
# MAGIC full stop) and treat anything outside the list as invalid.

# COMMAND ----------

label_list = "\n".join(f"- {c}" for c in CATEGORIES)
v2_prompt = F.concat(
    F.lit("You are a software security analyst. Classify the vulnerability in this package advisory into exactly one of "
          "these categories:\n" + label_list + "\nAnswer with the category name exactly as written and nothing else.\n\n"
          "Ecosystem: "), F.col("package_manager"), F.lit("\nAdvisory:\n"), F.col("description"))
v2 = call_ai(eval_sample.withColumn("prompt", v2_prompt), "prompt", max_tokens=20, version="v2")
v2 = v2.withColumn("ai_category", F.regexp_replace(F.trim("ai_answer"), r"[.\s]+$", ""))
save_run(v2, ["package_manager", "vuln_id", "prompt_version", "endpoint", "run_at_utc", "ai_answer", "ai_error"])
record_eval("A type", "v2 label list", category_metrics(v2, "ai_category"))

# COMMAND ----------

# MAGIC %md
# MAGIC **v3: structured output.** Same instructions, but `responseFormat` forces a JSON object, and we ask for two more fields that our
# MAGIC data lacks: the attack vector and whether a user must take an action. A one-line summary helps the dashboard.

# COMMAND ----------


import json

V3_FORMAT = json.dumps({
    "type": "json_schema",
    "json_schema": {
        "name": "advisory_classification",
        "strict": True,
        "schema": {
            "type": "object",
            "properties": {
                "category": {
                    "type": "string"
                },
                "attack_vector": {
                    "type": "string"
                },
                "user_interaction_required": {
                    "type": "boolean"
                },
                "summary": {
                    "type": "string"
                }
            },
            "required": [
                "category",
                "attack_vector",
                "user_interaction_required",
                "summary"
            ],
            "additionalProperties": False
        }
    }
})
  
v3_instructions = ("You are a software security analyst. Read the package advisory and return JSON with:\n"
                   "category: exactly one of [" + "; ".join(CATEGORIES) + "]\n"
                   "attack_vector: one of [network; local; physical; unknown]\n"
                   "user_interaction_required: true if a user must click, open or run something, else false\n"
                   "summary: at most 15 words, plain English\n\nEcosystem: ")
v3_prompt = F.concat(F.lit(v3_instructions), F.col("package_manager"), F.lit("\nAdvisory:\n"), F.col("description"))
v3_schema = T.StructType([T.StructField("category", T.StringType()), T.StructField("attack_vector", T.StringType()),
                          T.StructField("user_interaction_required", T.BooleanType()), T.StructField("summary", T.StringType())])


def parse_v3(df):
    return (df.withColumn("parsed", F.from_json("ai_answer", v3_schema))
            .withColumn("ai_category", F.col("parsed.category")).withColumn("attack_vector", F.col("parsed.attack_vector"))
            .withColumn("user_interaction_required", F.col("parsed.user_interaction_required"))
            .withColumn("ai_summary", F.col("parsed.summary")).drop("parsed"))

v3_test = parse_v3(
    call_ai(
        eval_sample.limit(1).withColumn("prompt", v3_prompt),
        "prompt",
        V3_FORMAT,
        max_tokens=120,
        version="v3_test"
    )
)

display(
    v3_test.select(
        "ai_answer",
        "ai_error",
        "ai_category",
        "attack_vector",
        "user_interaction_required",
        "ai_summary"
    )
)

v3 = parse_v3(call_ai(eval_sample.withColumn("prompt", v3_prompt), "prompt", V3_FORMAT, max_tokens=120, version="v3"))
save_run(v3, ["package_manager", "vuln_id", "prompt_version", "endpoint", "run_at_utc", "ai_answer", "ai_error"])
record_eval("A type", "v3 structured output", category_metrics(v3, "ai_category"))

# Repeat 30 rows to measure how stable the answers are at temperature 0.
again = parse_v3(call_ai(eval_sample.limit(30).withColumn("prompt", v3_prompt), "prompt", V3_FORMAT, 120, "v3_repeat"))
agree = (v3.select("vuln_id", "package_manager", F.col("ai_category").alias("first"))
         .join(again.select("vuln_id", "package_manager", F.col("ai_category").alias("second")), ["vuln_id", "package_manager"]))
record_eval("A type", "v3 repeat agreement", {"rows": agree.count(),
                                               "agreement": agree.filter("first = second").count() / max(agree.count(), 1)})

print("Where v3 and the reference disagree most (reference -> AI):")
display(v3.filter("ai_category <> reference_category").groupBy("reference_category", "ai_category").count()
        .orderBy(F.desc("count")).limit(10))
print("Error messages, if any:")
display(v3.filter("ai_error IS NOT NULL").select("vuln_id", "ai_error").limit(5))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. Experiment B: can the LLM judge severity better than our model?
# MAGIC Same advisories as the 05 test split. The prompt asks for HIGH (CVSS 7 or more) or NOT_HIGH.

# COMMAND ----------

test_rows = (spark.table(f"{G}.severity_test_predictions").join(adv.select("package_manager", "vuln_id", "description"),
                                                                ["package_manager", "vuln_id"])
             .orderBy(F.xxhash64("vuln_id", F.lit(SEED))).limit(SAMPLE))
sev_prompt = F.concat(F.lit("You are a software security analyst. Based only on this advisory, would its CVSS base score be "
                            "7.0 or higher? Answer HIGH or NOT_HIGH only.\n\nEcosystem: "), F.col("package_manager"),
                      F.lit("\nAdvisory:\n"), F.col("description"))
if DRY_RUN:
    sev = test_rows.withColumn("ai_answer", F.when(F.lower("description").rlike("code execution|injection"), "HIGH")
                               .otherwise("NOT_HIGH")).withColumn("ai_error", F.lit(None).cast("string"))
else:
    sev = call_ai(test_rows.withColumn("prompt", sev_prompt), "prompt", max_tokens=5, version="severity_v1")
sev = sev.withColumn("ai_pred", F.when(F.upper(F.trim("ai_answer")).startswith("HIGH"), 1.0)
                     .when(F.upper(F.trim("ai_answer")).startswith("NOT"), 0.0))


def simple_scores(df, pred_col):
    rows = df.filter(F.col(pred_col).isNotNull())
    tp = rows.filter((F.col(pred_col) == 1) & (F.col("label") == 1)).count()
    fp = rows.filter((F.col(pred_col) == 1) & (F.col("label") == 0)).count()
    fn = rows.filter((F.col(pred_col) == 0) & (F.col("label") == 1)).count()
    tn = rows.filter((F.col(pred_col) == 0) & (F.col("label") == 0)).count()
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"rows": df.count(), "answered": rows.count(), "precision_1": p, "recall_1": r,
            "f1_1": 2 * p * r / (p + r) if p + r else 0.0, "accuracy": (tp + tn) / max(rows.count(), 1)}


record_eval("B severity", "LLM zero-shot", simple_scores(sev, "ai_pred"))
record_eval("B severity", "Spark ML chosen model (same rows)", simple_scores(sev, "prediction"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5. Experiment C: short notes for the top burden packages, checked by code
# MAGIC We give the model the numbers for the top 5 confirmed-vulnerable packages per ecosystem and ask for two sentences. Then code checks that every number in the
# MAGIC note appears in the input. A note with an invented number is marked as failed.

# COMMAND ----------

# Top 5 packages per ecosystem by confirmed vulnerable versions (04 validated scope), so notes never describe a wrong link.
confirmed = spark.table(f"{G}.associations_validated").filter("in_validated_scope")
top = (confirmed.groupBy("package_manager", "package_name")
       .agg(F.countDistinct("version_key_hash").alias("affected_versions"), F.countDistinct("vuln_id").alias("advisory_ids"),
            F.max("severity_score").alias("max_severity"))
       .withColumn("pct_of_ecosystem_versions",
                   F.round(100 * F.col("affected_versions") / F.sum("affected_versions").over(Window.partitionBy("package_manager")), 2))
       .withColumn("rank", F.row_number().over(Window.partitionBy("package_manager").orderBy(F.desc("affected_versions"), "package_name")))
       .filter("rank <= 5").drop("rank"))
facts = F.concat_ws("; ", F.concat(F.lit("package "), F.col("package_name")), F.concat(F.lit("ecosystem "), F.col("package_manager")),
                    F.concat(F.lit("affected versions "), F.col("affected_versions")),
                    F.concat(F.lit("advisories "), F.col("advisory_ids")),
                    F.concat(F.lit("highest score "), F.col("max_severity")),
                    F.concat(F.lit("share of ecosystem affected versions "), F.col("pct_of_ecosystem_versions"), F.lit("%")))
note_prompt = F.concat(F.lit("Write two short sentences for a package maintainer about this package's vulnerability record. "
                             "Use only these facts and do not add any other numbers.\nFacts: "), facts)
notes = call_ai(top.withColumn("facts", facts).withColumn("prompt", note_prompt), "prompt", max_tokens=90, version="notes_v1")


@F.udf(T.BooleanType())
def numbers_supported(note, fact_text):
    if note is None:
        return False
    allowed = set(re.findall(r"\d+(?:\.\d+)?", fact_text or ""))
    return all(n in allowed for n in re.findall(r"\d+(?:\.\d+)?", note))


notes = notes.withColumn("numbers_checked_ok", numbers_supported("ai_answer", "facts"))
(notes.select("package_manager", "package_name", F.col("ai_answer").alias("note"), "numbers_checked_ok", "prompt_version",
              "endpoint", "run_at_utc").write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.ai_package_notes"))
record_eval("C notes", "notes_v1", {"rows": notes.count(),
                                    "share_numbers_supported": notes.filter("numbers_checked_ok").count() / max(notes.count(), 1)})
display(spark.table(f"{G}.ai_package_notes"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6. Final use: label all vulnerability advisories with v3 (only when `full_run = yes`)
# MAGIC We label one row per distinct description to avoid paying twice for the same text, then join the labels back.

# COMMAND ----------

if FULL_RUN:
    # One row per distinct description; the ecosystem of its first advisory ID goes into the prompt.
    to_label = (adv.filter("record_type = 'vulnerability_advisory'")
                .groupBy("description").agg(F.min_by("package_manager", "vuln_id").alias("package_manager")))
    print("Distinct descriptions to label:", to_label.count())
    labelled_all = parse_v3(call_ai(to_label.withColumn("prompt", v3_prompt), "prompt", V3_FORMAT, 120, "v3_full"))
    ai_vuln_type = (adv.filter("record_type = 'vulnerability_advisory'").select("package_manager", "vuln_id", "description")
                    .join(labelled_all.select("description", "ai_category", "attack_vector", "user_interaction_required",
                                              "ai_summary", "ai_error", "prompt_version", "endpoint", "run_at_utc"),
                          "description", "left")
                    .withColumn("ai_category", F.when(F.col("ai_category").isin(CATEGORIES), F.col("ai_category")))
                    .drop("description"))
    ai_vuln_type.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.ai_vuln_type")
    t = spark.table(f"{G}.ai_vuln_type")
    print("Labelled advisories:", t.count(), "| valid labels:", t.filter("ai_category IS NOT NULL").count(),
          "| errors:", t.filter("ai_error IS NOT NULL").count())
else:
    print("full_run = no: skipped. Set it to yes once the sample results look good.")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 7. Save the evaluation and send back

# COMMAND ----------

(spark.createDataFrame(eval_rows, "experiment string, version string, metric string, value double")
 .withColumn("endpoint", F.lit("stub" if DRY_RUN else ENDPOINT)).withColumn("run_at_utc", F.lit(RUN_AT))
 .write.mode("append").option("mergeSchema", "true").saveAsTable(f"{G}.ai_eval"))
print("=== 06 ai_query summary ===")
print("Endpoint:", "stub (dry run)" if DRY_RUN else ENDPOINT, "| sample size:", SAMPLE, "| full run:", FULL_RUN)
for experiment, version, metric, value in eval_rows:
    print(f"  {experiment:<11} {version:<36} {metric:<24} {value:.3f}")