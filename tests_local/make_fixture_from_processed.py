"""Create a CSV file from the processed Phase 2 data for local testing.

We use source_multiplicity to bring back the repeated rows and first_source_row
to arrange the rows based on their original position. We keep the same six
column names. As per results/cleaning.json, Phase 2 did not make any trimming
or line-break changes.

This CSV has the same records as data.csv, but the file sizes are different
(819,172,157 and 820,011,561 bytes) because of CSV quoting. For the Bronze
layer in Databricks, we use the original data.csv.

Usage:
    python make_fixture_from_processed.py path/to/associations.parquet path/to/output/data.csv
"""
import sys

import duckdb

src, out = sys.argv[1], sys.argv[2]
con = duckdb.connect()
con.sql(f"""
COPY (
  SELECT package_name, package_manager, version_name, vuln_id, vuln_impact_raw AS vuln_impact, vuln_description
  FROM (SELECT *, unnest(range(source_multiplicity)) AS rep FROM '{src}')
  ORDER BY first_source_row, rep
) TO '{out}' (HEADER, DELIMITER ',', QUOTE '"', ESCAPE '"')
""")
print(con.sql(f"select count(*) from read_csv('{out}', all_varchar=true, header=true)").fetchall())
