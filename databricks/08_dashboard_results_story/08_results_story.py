# Databricks notebook source
# /// script
# [tool.databricks.environment]
# environment_version = "6"
# ///
# MAGIC %md
# MAGIC # 08 Results story: what DiB-25 tells us once the noise is removed
# MAGIC
# MAGIC This notebook is the final story of our project. It reads only Gold tables, draws the charts we use in the presentation and the
# MAGIC Databricks dashboard, and checks that every number we quote matches the tables. Run it last.
# MAGIC
# MAGIC **Research question (Phase 1).** How can we efficiently analyze millions of package-version records to identify and characterize
# MAGIC vulnerable dependencies across npm, PyPI, Cargo and RubyGems?
# MAGIC
# MAGIC **Use case 1.** How much of the recorded burden is real, and which unscored advisories need attention first? (`07_uc1`)
# MAGIC **Use case 2.** Which widely used vulnerable packages look unmaintained, and do releases warn us before advisories? (`07_uc2`)
# MAGIC
# MAGIC Every chart below says which table it comes from. Figures are saved as PNG files to the `gold.figures` volume so they can be
# MAGIC downloaded for the slides and the README.

# COMMAND ----------

import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from pyspark.sql import functions as F

dbutils.widgets.text("catalog", "workspace", "Unity Catalog name")
dbutils.widgets.text("figure_dir", "", "Folder for PNG figures (blank = /Volumes/<catalog>/gold/figures)")
CATALOG = dbutils.widgets.get("catalog").strip()
G = f"{CATALOG}.gold"
FIG_DIR = dbutils.widgets.get("figure_dir").strip()
if not FIG_DIR:
    spark.sql(f"CREATE VOLUME IF NOT EXISTS {CATALOG}.gold.figures")
    FIG_DIR = f"/Volumes/{CATALOG}/gold/figures"
os.makedirs(FIG_DIR, exist_ok=True)

# One fixed colour per ecosystem in every chart (checked for colour-blind separation). Text stays dark grey, never series colour.
ECO_ORDER = ["cargo", "npm", "pypi", "rubygems"]
ECO_COLOR = {"cargo": "#257de0", "npm": "#f47230", "pypi": "#00b894", "rubygems": "#f2a600"}
TEXT, TEXT2, GRID, NEUTRAL = "#191919", "#666666", "#e6e6e6", "#b8b8b8"
plt.rcParams.update({"font.size": 10, "axes.edgecolor": GRID, "axes.labelcolor": TEXT2, "xtick.color": TEXT2,
                     "ytick.color": TEXT2, "axes.titlecolor": TEXT, "axes.titlesize": 12, "axes.titleweight": "bold",
                     "axes.spines.top": False, "axes.spines.right": False, "axes.grid": True, "grid.color": GRID,
                     "grid.linewidth": 0.8, "axes.axisbelow": True, "figure.dpi": 110, "savefig.dpi": 200,
                     "savefig.bbox": "tight"})
checks = []


def finish(fig, name, source):
    # Put the source line about 0.45 inch below the axes area, so it never overlaps the x-axis label.
    fig.text(0.0, -0.45 / fig.get_figheight(), f"Source: {source}", fontsize=8, color=TEXT2, ha="left", va="top",
             transform=fig.transFigure)
    path = os.path.join(FIG_DIR, f"{name}.png")
    fig.savefig(path)
    print("Saved", path)
    display(fig)
    plt.close(fig)


def check(name, condition, detail=""):
    checks.append((name, bool(condition), detail))
    print(("PASS " if condition else "FAIL ") + name + (f"  ({detail})" if detail else ""))


def pdf(table):
    return spark.table(f"{G}.{table}").toPandas()

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1. What is really in each ecosystem's records? (use case 1, areas 1, 9, 10)
# MAGIC Each bar is one ecosystem's Silver rows split by what they turned out to be after the OSV check. Read across: how much of the
# MAGIC bar is confirmed vulnerabilities (blue) versus malware reports and wrong links.

# COMMAND ----------

comp = pdf("uc1_record_composition")
labels = ["confirmed vulnerability", "not checkable", "fixed version listed as affected", "wrong link", "malware report"]
label_color = {"confirmed vulnerability": "#257de0", "not checkable": NEUTRAL, "fixed version listed as affected": "#00b894",
               "wrong link": "#f47230", "malware report": "#6a4ce2"}
fig, ax = plt.subplots(figsize=(8, 3.2))
for i, eco in enumerate(ECO_ORDER):
    left = 0.0
    for label in labels:
        pct = float(comp[(comp.package_manager == eco) & (comp.row_label == label)].pct_of_ecosystem_rows.sum())
        if pct > 0:
            ax.barh(i, pct, left=left, height=0.6, color=label_color[label], edgecolor="white", linewidth=2)
            if pct >= 6:
                ax.text(left + pct / 2, i, f"{pct:.0f}%", ha="center", va="center", fontsize=8, color="white")
        left += pct
ax.set_yticks(range(len(ECO_ORDER)), ECO_ORDER)
ax.invert_yaxis()
ax.set_xlim(0, 100)
ax.set_xlabel("% of the ecosystem's association rows")
ax.grid(axis="y", visible=False)
ax.legend(handles=[plt.Rectangle((0, 0), 1, 1, color=label_color[l]) for l in labels], labels=labels, ncol=3,
          loc="lower left", bbox_to_anchor=(0, 1.0), frameon=False, fontsize=8)
ax.set_title("What the association rows really are", loc="left", pad=44)
finish(fig, "01_record_composition", f"{G}.uc1_record_composition")
display(comp)
silver_rows = spark.table(f"{CATALOG}.silver.associations").count()
check("composition covers every Silver row", int(comp.rows.sum()) == silver_rows, f"{int(comp.rows.sum()):,} vs {silver_rows:,}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2. Is the burden still concentrated after cleaning? (areas 10, 11, 17)
# MAGIC Lorenz curves for confirmed vulnerabilities only: packages sorted from smallest to largest burden. The further a curve bends
# MAGIC below the diagonal, the more the burden sits in a few packages. The bar chart compares the top 1% share before and after cleaning.

# COMMAND ----------

conf = spark.table(f"{G}.associations_validated").filter("in_validated_scope")
per_pkg = (conf.groupBy("package_manager", "package_name").agg(F.countDistinct("version_key_hash").alias("v"))
           .toPandas())
fig, ax = plt.subplots(figsize=(5.2, 4.6))
ax.plot([0, 1], [0, 1], color=NEUTRAL, linewidth=1, linestyle="--")
for eco in ECO_ORDER:
    v = per_pkg[per_pkg.package_manager == eco].v.sort_values().to_numpy(dtype=float)
    if len(v) == 0:
        continue
    x = [0.0] + [(i + 1) / len(v) for i in range(len(v))]
    y = [0.0] + list((v.cumsum() / v.sum()))
    ax.plot(x, y, color=ECO_COLOR[eco], linewidth=2)
    k = int(len(x) * 0.80)
    ax.text(x[k] + 0.02, y[k], eco, color=TEXT, fontsize=9, va="center")
ax.set_xlabel("Share of packages (smallest burden first)")
ax.set_ylabel("Share of confirmed vulnerable versions")
ax.set_xlim(0, 1)
ax.set_ylim(0, 1)
ax.legend(handles=[plt.Line2D([0], [0], color=ECO_COLOR[e], linewidth=2) for e in ECO_ORDER], labels=ECO_ORDER,
          frameon=False, loc="upper left", fontsize=8)
ax.set_title("Burden concentration, confirmed vulnerabilities", loc="left")
finish(fig, "02_lorenz_confirmed", f"{G}.associations_validated (in_validated_scope)")

ba = pdf("uc1_burden_before_after")
views = ["all records (Phase 2 view)", "confirmed vulnerabilities only"]
fig, ax = plt.subplots(figsize=(7, 3.4))
width = 0.38
for j, view in enumerate(views):
    vals = [float(ba[(ba.package_manager == e) & (ba.view == view)].top1pct_share.sum()) for e in ECO_ORDER]
    bars = ax.bar([i + (j - 0.5) * width for i in range(len(ECO_ORDER))], vals, width=width - 0.03,
                  color=NEUTRAL if j == 0 else "#257de0", label=view)
    for b, val in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, val + 1, f"{val:.0f}%", ha="center", fontsize=8, color=TEXT)
ax.set_xticks(range(len(ECO_ORDER)), ECO_ORDER)
ax.set_ylabel("% of affected versions held by top 1% of packages")
ax.grid(axis="x", visible=False)
ax.legend(frameon=False, fontsize=8, loc="upper left", bbox_to_anchor=(0, 1.15), ncol=2)
ax.set_title("Top 1% share, before and after cleaning", loc="left", pad=26)
finish(fig, "03_top1pct_before_after", f"{G}.uc1_burden_before_after")
display(ba)

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Why are scores zero? (area 1)

# COMMAND ----------

zero = pdf("uc1_zero_score_reasons")
reasons = list(zero.groupby("zero_score_explanation").advisories.sum().sort_values(ascending=False).index)
reason_color = dict(zip(reasons, ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17"][: len(reasons)]))
fig, ax = plt.subplots(figsize=(8, 3.2))
for i, eco in enumerate(ECO_ORDER):
    left = 0.0
    for reason in reasons:
        pct = float(zero[(zero.package_manager == eco) & (zero.zero_score_explanation == reason)].pct_of_ecosystem_zero_scores.sum())
        if pct > 0:
            ax.barh(i, pct, left=left, height=0.6, color=reason_color[reason], edgecolor="white", linewidth=2)
            if pct >= 8:
                ax.text(left + pct / 2, i, f"{pct:.0f}%", ha="center", va="center", fontsize=8, color="white")
        left += pct
ax.set_yticks(range(len(ECO_ORDER)), ECO_ORDER)
ax.invert_yaxis()
ax.set_xlim(0, 100)
ax.set_xlabel("% of the ecosystem's zero-score advisories")
ax.grid(axis="y", visible=False)
ax.legend(handles=[plt.Rectangle((0, 0), 1, 1, color=reason_color[r]) for r in reasons], labels=reasons, ncol=3,
          loc="lower left", bbox_to_anchor=(0, 1.0), frameon=False, fontsize=8)
ax.set_title("What a recorded score of 0 means", loc="left", pad=48)
finish(fig, "04_zero_score_reasons", f"{G}.uc1_zero_score_reasons")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. Model results (05) and the ai_query comparison (06)
# MAGIC Test-set PR-AUC for every severity model, next to the baselines. PR-AUC is the area under the precision-recall curve: it rewards
# MAGIC models that put true High/Critical advisories at the top of the list, which is what a triage team needs.

# COMMAND ----------

mr = pdf("model_results")
sev = mr[(mr.task == "A severity") & (mr.split == "test")].pivot_table(index="model", columns="metric", values="value")
sev = sev.sort_values("pr_auc")
# Two panels on the same 0-1 scale. PR-AUC ranks models by how well they order advisories; for the two 0/1 baselines it is
# optimistic (only two points on the curve), so macro F1 is shown next to it as a fair comparison at one threshold.
fig, axes = plt.subplots(1, 2, figsize=(10, 0.45 * len(sev) + 1.2), sharey=True)
colors = [NEUTRAL if ("baseline" in m or "no text" in m) else "#257de0" for m in sev.index]
for ax, metric, label in [(axes[0], "pr_auc", "PR-AUC"), (axes[1], "macro_f1", "Macro F1 at threshold 0.5")]:
    bars = ax.barh(sev.index, sev[metric], color=colors, height=0.6)
    for b, val in zip(bars, sev[metric]):
        ax.text(val + 0.01, b.get_y() + b.get_height() / 2, f"{val:.3f}", va="center", fontsize=8, color=TEXT)
    ax.set_xlim(0, 1)
    ax.set_xlabel(label)
    ax.grid(axis="y", visible=False)
axes[0].set_title("Severity triage on the grouped test set (grey = baseline or ablation)", loc="left")
finish(fig, "05_severity_models", f"{G}.model_results (task A, split test)")
display(mr[mr.metric.isin(["pr_auc", "roc_auc", "macro_f1", "f1_1", "recall_1", "precision_1"])]
        .pivot_table(index=["task", "model", "split"], columns="metric", values="value").round(3).reset_index())

if spark.catalog.tableExists(f"{G}.ai_eval"):
    ai = pdf("ai_eval")
    # Keep the latest run of each version; 06 appends, so earlier runs stay in the table as history.
    ai = ai.sort_values("run_at_utc").drop_duplicates(["experiment", "version", "metric"], keep="last")
    display(ai.pivot_table(index=["experiment", "version"], columns="metric", values="value").round(3).reset_index())
    a = ai[(ai.experiment == "A type") & (ai.metric == "accuracy")]
    if len(a):
        fig, ax = plt.subplots(figsize=(6, 0.5 * len(a) + 1))
        bars = ax.barh(a.version, a.value, color=[NEUTRAL if "baseline" in v else "#257de0" for v in a.version], height=0.6)
        for b, val in zip(bars, a.value):
            ax.text(val + 0.01, b.get_y() + b.get_height() / 2, f"{val:.2f}", va="center", fontsize=8, color=TEXT)
        ax.set_xlim(0, 1)
        ax.set_xlabel("Agreement with the CWE-based reference category")
        ax.grid(axis="y", visible=False)
        ax.set_title("ai_query prompt versions", loc="left")
        finish(fig, "06_ai_prompt_versions", f"{G}.ai_eval")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 5. Maintenance and release timing (use case 2, areas 13, 14, 15)

# COMMAND ----------

fx = pdf("uc2_fix_timing_summary")
order = ["fix over a year before (advisory added later)", "fix up to a year before advisory", "fix within 7 days after",
         "fix more than 7 days after", "fixed version not found in registry", "no fixed version in OSV"]
fix_color = dict(zip(order, ["#84b9f3", "#257de0", "#00b894", "#f47230", NEUTRAL, "#dddddd"]))
fig, ax = plt.subplots(figsize=(8, 3.2))
for i, eco in enumerate(ECO_ORDER):
    left = 0.0
    for label in order:
        pct = float(fx[(fx.package_manager == eco) & (fx.fix_timing == label)].pct.sum())
        if pct > 0:
            ax.barh(i, pct, left=left, height=0.6, color=fix_color[label], edgecolor="white", linewidth=2)
            if pct >= 8:
                ax.text(left + pct / 2, i, f"{pct:.0f}%", ha="center", va="center", fontsize=8,
                        color="white" if label in order[1:4] else TEXT)
        left += pct
ax.set_yticks(range(len(ECO_ORDER)), ECO_ORDER)
ax.invert_yaxis()
ax.set_xlim(0, 100)
ax.set_xlabel("% of confirmed advisory-package pairs")
ax.grid(axis="y", visible=False)
ax.legend(handles=[plt.Rectangle((0, 0), 1, 1, color=fix_color[l]) for l in order], labels=order, ncol=2,
          loc="lower left", bbox_to_anchor=(0, 1.0), frameon=False, fontsize=8)
ax.set_title("When was the fix released, compared with the advisory?", loc="left", pad=60)
finish(fig, "07_fix_timing", f"{G}.uc2_fix_timing_summary")

cov = pdf("uc2_registry_coverage")
fig, ax = plt.subplots(figsize=(6, 3))
vals = [float(cov[cov.package_manager == e].pct_inactive_2y.sum()) for e in ECO_ORDER]
bars = ax.bar(ECO_ORDER, vals, color=[ECO_COLOR[e] for e in ECO_ORDER], width=0.55)
for b, val in zip(bars, vals):
    ax.text(b.get_x() + b.get_width() / 2, val + 1, f"{val:.0f}%", ha="center", fontsize=9, color=TEXT)
ax.set_ylabel("% with no release in 2 years")
ax.grid(axis="x", visible=False)
ax.set_title("Confirmed-vulnerable packages with no release for 2 years", loc="left")
finish(fig, "08_inactive_share", f"{G}.uc2_registry_coverage")
print("Watchlist (widely used, vulnerable, not maintained):")
display(spark.table(f"{G}.uc2_watchlist").limit(15))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 6. Final result checks
# MAGIC These checks make sure the story, the dashboard and the README quote the same numbers as the Gold tables.

# COMMAND ----------

val = spark.table(f"{G}.associations_validated")
check("validated table keeps every Silver row", val.count() == silver_rows)
check("every validated row has an OSV status", val.filter("osv_status IS NULL").count() == 0)
gold_pkgs = spark.table(f"{G}.package_profile").count()
check("package profile matches Phase 2 package count (17,583)", gold_pkgs == 17583, f"{gold_pkgs:,}")
n_conf = conf.count()
check("confirmed rows equal the sum in uc1_record_composition",
      n_conf == int(comp[comp.row_label == "confirmed vulnerability"].rows.sum()), f"{n_conf:,}")
sev_test = mr[(mr.task == "A severity") & (mr.split == "test")]
check("every severity model has test metrics", sev_test.model.nunique() >= 4, f"{sev_test.model.nunique()} models")
print(f"\n{sum(ok for _, ok, _ in checks)} of {len(checks)} checks passed")
spark.createDataFrame([(n, ok, d) for n, ok, d in checks], "check string, passed boolean, detail string") \
    .write.mode("overwrite").option("overwriteSchema", "true").saveAsTable(f"{G}.story_checks")