"""Run Databricks Python notebooks locally using PySpark.

We use this script just to check if the notebook logic works locally.
We still have to run the notebooks in our Databricks workspace.

For local testing, we use Parquet tables in place of Delta tables in Unity
Catalog. We skip volumes and table comments. The display() function shows
the first few rows.

Usage (from any folder):
    python run_notebook_locally.py NOTEBOOK.py [NOTEBOOK2.py ...] --warehouse DIR [--widget name=value ...]

We can run multiple notebooks one after another. The Derby metastore in
the warehouse folder keeps the tables, so we can run the later stages
separately if needed.
"""
import argparse
import os
import sys
import time
from pathlib import Path


class _Widgets:
    def __init__(self, overrides):
        self._values = dict(overrides)

    def text(self, name, default, label=None):
        self._values.setdefault(name, default)

    def dropdown(self, name, default, choices, label=None):
        self._values.setdefault(name, default)

    def get(self, name):
        return self._values[name]


class _DbUtils:
    def __init__(self, overrides):
        self.widgets = _Widgets(overrides)


def _display(obj, rows=25):
    kind = type(obj).__module__
    if kind.startswith("matplotlib"):
        print("[figure]")  # the notebook saves the figures as PNG files
    elif kind.startswith("pandas"):
        print(obj.head(rows).to_string())
    elif hasattr(obj, "show"):
        obj.show(rows, truncate=60)
    else:
        print(obj)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("notebooks", nargs="+")
    parser.add_argument("--warehouse", required=True)
    parser.add_argument("--widget", action="append", default=[])
    args = parser.parse_args()

    os.environ.pop("DATABRICKS_RUNTIME_VERSION", None)
    os.environ.setdefault("PYSPARK_PYTHON", sys.executable)  # keep the same Python environment for driver and workers (e.g. cvss)
    from pyspark.sql import SparkSession

    spark = (
        SparkSession.builder.master("local[4]")
        .appName("phase3-local-test")
        .config("spark.driver.memory", "8g")
        .config("spark.sql.shuffle.partitions", "16")
        .config("spark.sql.warehouse.dir", str(Path(args.warehouse).resolve()))
        .config("spark.ui.enabled", "false")
        .config("spark.hadoop.javax.jdo.option.ConnectionURL",
                f"jdbc:derby:;databaseName={Path(args.warehouse).resolve() / 'metastore_db'};create=true")
        .enableHiveSupport()
        .getOrCreate()
    )
    spark.sparkContext.setLogLevel("ERROR")

    overrides = dict(item.split("=", 1) for item in args.widget)
    for notebook in args.notebooks:
        source = Path(notebook).read_text(encoding="utf-8")
        cells = source.split("# COMMAND ----------")
        namespace = {"spark": spark, "dbutils": _DbUtils(overrides), "display": _display, "__name__": "__notebook__"}
        started = time.perf_counter()
        print(f"\n===== {Path(notebook).name} =====", flush=True)
        for index, cell in enumerate(cells, start=1):
            code = "\n".join(line for line in cell.splitlines() if not line.startswith("# MAGIC"))
            if not code.strip() or code.strip() == "# Databricks notebook source":
                continue
            print(f"\n----- cell {index} -----", flush=True)
            exec(compile(code, f"{Path(notebook).name}:cell{index}", "exec"), namespace)
        print(f"\n{Path(notebook).name} finished in {time.perf_counter() - started:.1f} s")
    spark.stop()


if __name__ == "__main__":
    sys.exit(main())
