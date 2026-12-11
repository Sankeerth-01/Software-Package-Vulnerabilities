"""Download OSV advisory archives and keep only the advisories that appear in our DiB-25 data.

Secondary source 1 for Phase 3 (stage 04). Standard library only, so it runs on a laptop or in a Databricks notebook.

Source: OSV.dev bulk exports, one archive per ecosystem:
    https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip   (documented at https://google.github.io/osv.dev/data)

Usage (from the repo root):
    python tools/fetch_osv_records.py --ids data/secondary/our_advisory_ids.csv --out data/secondary

Outputs:
    osv_records.jsonl.gz   one OSV JSON record per line (only IDs found in our data), plus "_source_archives"
    osv_manifest.json      retrieval time, archive URLs, sizes, SHA256 hashes and match counts
"""
import argparse
import csv
import datetime
import gzip
import hashlib
import json
import urllib.request
import zipfile
from pathlib import Path

ARCHIVES = ["npm", "PyPI", "RubyGems", "crates.io"]
URL = "https://storage.googleapis.com/osv-vulnerabilities/{}/all.zip"


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(8 * 1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ids", required=True, help="CSV with a vuln_id column")
    parser.add_argument("--out", required=True)
    parser.add_argument("--download-dir", default=None, help="Where to keep the zip files (default: <out>/osv_zips)")
    parser.add_argument("--skip-download", action="store_true", help="Reuse zips already in --download-dir")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    zips = Path(args.download_dir) if args.download_dir else out / "osv_zips"
    zips.mkdir(parents=True, exist_ok=True)

    with open(args.ids, newline="", encoding="utf-8") as handle:
        wanted = {row["vuln_id"].strip() for row in csv.DictReader(handle)}
    print(f"Advisory IDs in our data: {len(wanted):,}")

    manifest = {"retrieved_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "source": "OSV.dev bulk export (https://google.github.io/osv.dev/data)", "archives": []}
    records = {}
    for ecosystem in ARCHIVES:
        target = zips / f"{ecosystem}.zip"
        if not args.skip_download:
            print("Downloading", URL.format(ecosystem))
            urllib.request.urlretrieve(URL.format(ecosystem), target)
        found = 0
        with zipfile.ZipFile(target) as archive:
            names = archive.namelist()
            for name in names:
                advisory_id = name.rsplit("/", 1)[-1].removesuffix(".json")
                if advisory_id not in wanted:
                    continue
                record = json.loads(archive.read(name))
                found += 1
                if record["id"] in records:
                    records[record["id"]]["_source_archives"].append(ecosystem)
                else:
                    record["_source_archives"] = [ecosystem]
                    records[record["id"]] = record
        manifest["archives"].append({"ecosystem": ecosystem, "url": URL.format(ecosystem), "bytes": target.stat().st_size,
                                     "sha256": sha256(target), "records_in_archive": len(names),
                                     "matching_our_ids": found})
        print(f"  {ecosystem}: {len(names):,} records in archive, {found:,} match our IDs")

    with gzip.open(out / "osv_records.jsonl.gz", "wt", encoding="utf-8") as handle:
        for advisory_id in sorted(records):
            handle.write(json.dumps(records[advisory_id], ensure_ascii=False) + "\n")

    manifest["our_advisory_ids"] = len(wanted)
    manifest["matched_advisory_ids"] = len(records)
    manifest["unmatched_advisory_ids"] = len(wanted - set(records))
    manifest["unmatched_by_prefix"] = {}
    for advisory_id in sorted(wanted - set(records)):
        prefix = advisory_id.split("-", 1)[0]
        manifest["unmatched_by_prefix"][prefix] = manifest["unmatched_by_prefix"].get(prefix, 0) + 1
    (out / "osv_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Matched {len(records):,} of {len(wanted):,} advisory IDs. Unmatched by prefix: {manifest['unmatched_by_prefix']}")


if __name__ == "__main__":
    main()
