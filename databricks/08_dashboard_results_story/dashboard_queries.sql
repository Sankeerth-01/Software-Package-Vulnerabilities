-- Databricks AI/BI dashboard "DiB-25 vulnerability burden: what is real and what to watch"
-- One dataset per block. In the dashboard's Data tab, click "Create from SQL", paste one block, and name the dataset
-- with the name in its header. All queries read Gold tables only (catalog `workspace`).

-- =====================================================================================================================
-- Dataset: d01_headline_numbers  (page 1, four counter widgets)
-- =====================================================================================================================
SELECT
  (SELECT COUNT(*) FROM workspace.bronze.associations_raw)                                   AS raw_rows,
  (SELECT COUNT(*) FROM workspace.silver.associations)                                       AS silver_rows,
  (SELECT COUNT(*) FROM workspace.gold.associations_validated WHERE in_validated_scope)      AS confirmed_vulnerability_rows,
  (SELECT COUNT(DISTINCT package_manager, package_name)
     FROM workspace.gold.associations_validated WHERE in_validated_scope)                    AS confirmed_vulnerable_packages;

-- =====================================================================================================================
-- Dataset: d02_record_composition  (page 1, 100% stacked bar: x = pct_of_ecosystem_rows, y = package_manager, colour = row_label)
-- =====================================================================================================================
SELECT package_manager, row_label, rows, packages, advisory_ids, pct_of_ecosystem_rows
FROM workspace.gold.uc1_record_composition
ORDER BY package_manager, rows DESC;

-- =====================================================================================================================
-- Dataset: d03_burden_before_after  (page 1, grouped bar: x = package_manager, y = top1pct_share, colour = view; also a table)
-- =====================================================================================================================
SELECT package_manager, view, packages, affected_versions, top1pct_share, top10pct_share, gini, pct_rows_high_critical
FROM workspace.gold.uc1_burden_before_after
ORDER BY package_manager, view;

-- =====================================================================================================================
-- Dataset: d04_lorenz_points  (page 1, line chart: x = package_share, y = burden_share, colour = package_manager,
--                              filter scope = 'vulnerabilities_only')
-- =====================================================================================================================
SELECT scope, package_manager, point, package_share, burden_share
FROM workspace.gold.lorenz_points
ORDER BY scope, package_manager, point;

-- =====================================================================================================================
-- Dataset: d05_top_packages  (page 1, table: real package examples, area 6)
-- =====================================================================================================================
SELECT package_manager, rank, package_name, confirmed_versions, advisories, max_score, example_advisories
FROM workspace.gold.uc1_top_packages_validated
ORDER BY package_manager, rank;

-- =====================================================================================================================
-- Dataset: d06_zero_score_reasons  (page 2, stacked bar: x = package_manager, y = advisories, colour = zero_score_explanation)
-- =====================================================================================================================
SELECT package_manager, record_type, zero_score_explanation, advisories, pct_of_ecosystem_zero_scores
FROM workspace.gold.uc1_zero_score_reasons;

-- =====================================================================================================================
-- Dataset: d07_triage_list  (page 2, table with a package_manager filter widget)
-- =====================================================================================================================
SELECT package_manager, vuln_id, example_package, reach_versions, p_high_or_critical, priority_score,
       osv_cvss_score, ghsa_severity_label, osv_says_high
FROM workspace.gold.uc1_triage_list
ORDER BY priority_score DESC
LIMIT 200;

-- =====================================================================================================================
-- Dataset: d08_model_results  (page 2, bar: x = value, y = model, filter task / split / metric; also a table)
-- =====================================================================================================================
SELECT task, model, split, metric, ROUND(value, 3) AS value, params, note
FROM workspace.gold.model_results
WHERE metric IN ('pr_auc', 'roc_auc', 'macro_f1', 'precision_1', 'recall_1', 'f1_1', 'silhouette');

-- =====================================================================================================================
-- Dataset: d09_ai_eval  (page 2, table and bar: accuracy by prompt version)
-- =====================================================================================================================
SELECT experiment, version, metric, ROUND(value, 3) AS value, endpoint, run_at_utc
FROM workspace.gold.ai_eval
QUALIFY ROW_NUMBER() OVER (PARTITION BY experiment, version, metric ORDER BY run_at_utc DESC) = 1;

-- =====================================================================================================================
-- Dataset: d10_high_critical_by_type  (page 2, stacked bar: x = package_manager, y = pct, colour = category)
-- =====================================================================================================================
SELECT package_manager, category, high_critical_advisories, pct, category_source
FROM workspace.gold.uc1_high_critical_by_type;

-- =====================================================================================================================
-- Dataset: d11_registry_coverage  (page 3, bar: x = package_manager, y = pct_inactive_2y; also a table)
-- =====================================================================================================================
SELECT * FROM workspace.gold.uc2_registry_coverage ORDER BY package_manager;

-- =====================================================================================================================
-- Dataset: d12_watchlist  (page 3, table: widely used, vulnerable, not maintained, area 13)
-- =====================================================================================================================
SELECT package_manager, package_name, usage_measure, usage_value, usage_percentile, confirmed_advisories,
       confirmed_max_score, releases_before_snapshot, days_since_last_release, package_deprecated, small_project,
       releases_after_snapshot
FROM workspace.gold.uc2_watchlist
ORDER BY confirmed_max_score DESC, usage_value DESC;

-- =====================================================================================================================
-- Dataset: d13_fix_timing  (page 3, 100% stacked bar: x = pct, y = package_manager, colour = fix_timing, area 14)
-- =====================================================================================================================
SELECT package_manager, fix_timing, count AS pairs, pct FROM workspace.gold.uc2_fix_timing_summary;

-- =====================================================================================================================
-- Dataset: d14_release_burst  (page 3, table: releases just before advisories vs normal pace, areas 14 and 15)
-- =====================================================================================================================
SELECT * FROM workspace.gold.uc2_release_burst ORDER BY package_manager;

-- =====================================================================================================================
-- Dataset: d15_latest_version_affected  (page 3, bar: % of packages whose highest stable release at the snapshot is affected)
-- =====================================================================================================================
SELECT package_manager,
       COUNT(*)                                              AS packages,
       SUM(CAST(latest_is_affected AS INT))                  AS latest_affected,
       ROUND(100 * AVG(CAST(latest_is_affected AS INT)), 2)  AS pct_latest_affected
FROM workspace.gold.uc2_latest_version_affected
GROUP BY package_manager
ORDER BY package_manager;

-- =====================================================================================================================
-- Dataset: d16_clusters  (page 3, table: cluster profiles from 05 task B)
-- =====================================================================================================================
SELECT * FROM workspace.gold.cluster_profiles ORDER BY cluster;

-- =====================================================================================================================
-- Dataset: d17_secondary_match  (page 4, table: OSV and registry match rates, stage 04 evidence)
-- =====================================================================================================================
SELECT source, what, package_manager, total, matched, match_rate_pct
FROM workspace.gold.secondary_match_report
ORDER BY source, what, package_manager;
