"""Collect release history and usage numbers from the official package registries.

Secondary source 2 for Phase 3 (stage 04). Standard library only. It looks up every non-malware package in our
DiB-25 data (4,412 packages) in its own registry:

| Ecosystem | Release dates per version | Usage numbers |
| --- | --- | --- |
| npm | registry.npmjs.org/<name> ("time" map, "deprecated") | registry.npmjs.org/-/v1/search: monthly downloads, dependents |
| PyPI | pypi.org/pypi/<name>/json (first upload time, "yanked") | none available from pypi.org |
| Cargo | crates.io/api/v1/crates/<name> ("created_at", "yanked") | total and 90-day downloads, reverse dependencies |
| RubyGems | rubygems.org/api/v1/versions/<name>.json ("created_at") | total downloads, reverse dependencies |

Usage (from the repo root):
    python tools/fetch_registry_metadata.py --packages data/secondary/our_non_malware_packages.csv --out data/secondary

Outputs:
    registry_versions.csv.gz   one row per (ecosystem, package, version) the registry lists
    registry_packages.csv.gz   one row per package: lookup status, first/latest release, usage numbers
    registry_manifest.json     retrieval time, endpoints, counts and errors
The registries are live, so a rerun on a later date can return newer releases.
"""
import argparse
import csv
import datetime
import gzip
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

USER_AGENT = "eas587-course-project-phase3 (package release history research)"


class RateLimiter:
    def __init__(self, per_second):
        self.interval = 1.0 / per_second
        self.lock = threading.Lock()
        self.next_time = 0.0

    def wait(self):
        with self.lock:
            now = time.monotonic()
            if now < self.next_time:
                time.sleep(self.next_time - now)
            self.next_time = max(now, self.next_time) + self.interval


LIMITS = {"npm": RateLimiter(20), "pypi": RateLimiter(20), "cargo": RateLimiter(1), "rubygems": RateLimiter(8)}


def get_json(url, ecosystem, retries=3):
    for attempt in range(retries):
        LIMITS[ecosystem].wait()
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            if error.code in (404, 410):
                return error.code, None
            if attempt == retries - 1:
                return error.code, None
        except Exception:  # network hiccup: retry
            if attempt == retries - 1:
                return -1, None
        time.sleep(2 * (attempt + 1))
    return -1, None


def quote(name):
    return urllib.parse.quote(name, safe="")


def fetch_npm(name):
    status, doc = get_json(f"https://registry.npmjs.org/{quote(name)}", "npm")
    versions, info = [], {"http_status": status}
    if doc:
        times = doc.get("time", {})
        listed = doc.get("versions", {})
        for version, published in times.items():
            # "unpublished" holds a dict about a removed package, not a release date.
            if version in ("created", "modified", "unpublished") or not isinstance(published, str):
                continue
            meta = listed.get(version, {})
            versions.append((version, published, bool(meta.get("deprecated")) if meta else None))
        latest = doc.get("dist-tags", {}).get("latest")
        info.update(latest_version=latest,
                    package_deprecated=bool(listed.get(latest, {}).get("deprecated")) if latest else None,
                    unpublished="unpublished" in times)
        _, search = get_json(f"https://registry.npmjs.org/-/v1/search?text={quote(name)}&size=5", "npm")
        for hit in (search or {}).get("objects", []):
            if hit.get("package", {}).get("name") == name:
                info.update(downloads=(hit.get("downloads") or {}).get("monthly"), downloads_window="npm last month",
                            dependents=hit.get("dependents"), dependents_source="npm search API")
                break
    return versions, info


def fetch_pypi(name):
    status, doc = get_json(f"https://pypi.org/pypi/{quote(name)}/json", "pypi")
    versions, info = [], {"http_status": status}
    if doc:
        for version, files in doc.get("releases", {}).items():
            uploads = sorted(f["upload_time_iso_8601"] for f in files if f.get("upload_time_iso_8601"))
            yanked = all(f.get("yanked") for f in files) if files else None
            versions.append((version, uploads[0] if uploads else None, yanked))
        info.update(latest_version=doc.get("info", {}).get("version"),
                    package_deprecated=None)
    return versions, info


def fetch_cargo(name):
    status, doc = get_json(f"https://crates.io/api/v1/crates/{quote(name)}", "cargo")
    versions, info = [], {"http_status": status}
    if doc:
        for item in doc.get("versions", []):
            versions.append((item.get("num"), item.get("created_at"), item.get("yanked")))
        crate = doc.get("crate", {})
        info.update(latest_version=crate.get("max_stable_version") or crate.get("max_version"),
                    package_deprecated=None, downloads=crate.get("downloads"), downloads_window="crates.io all time",
                    recent_downloads=crate.get("recent_downloads"))
        _, reverse = get_json(f"https://crates.io/api/v1/crates/{quote(name)}/reverse_dependencies?per_page=1", "cargo")
        if reverse:
            info.update(dependents=(reverse.get("meta") or {}).get("total"), dependents_source="crates.io reverse_dependencies")
    return versions, info


def fetch_rubygems(name):
    status, doc = get_json(f"https://rubygems.org/api/v1/versions/{quote(name)}.json", "rubygems")
    versions, info = [], {"http_status": status}
    if doc:
        for item in doc:
            versions.append((item.get("number") + (f"-{item['platform']}" if item.get("platform") not in (None, "ruby") else ""),
                             item.get("created_at"), None))
        _, gem = get_json(f"https://rubygems.org/api/v1/gems/{quote(name)}.json", "rubygems")
        if gem:
            info.update(latest_version=gem.get("version"), package_deprecated=None,
                        downloads=gem.get("downloads"), downloads_window="rubygems.org all time")
        _, reverse = get_json(f"https://rubygems.org/api/v1/gems/{quote(name)}/reverse_dependencies.json", "rubygems")
        if isinstance(reverse, list):
            info.update(dependents=len(reverse), dependents_source="rubygems.org reverse_dependencies")
    return versions, info


FETCHERS = {"npm": fetch_npm, "pypi": fetch_pypi, "cargo": fetch_cargo, "rubygems": fetch_rubygems}
PACKAGE_FIELDS = ["package_manager", "package_name", "http_status", "error", "found", "versions_listed", "first_release_at",
                  "latest_release_at", "latest_version", "package_deprecated", "unpublished", "downloads",
                  "downloads_window", "recent_downloads", "dependents", "dependents_source", "fetched_at_utc"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--packages", required=True, help="CSV with package_manager and package_name columns")
    parser.add_argument("--out", required=True)
    parser.add_argument("--workers", type=int, default=12)
    parser.add_argument("--limit", type=int, default=0, help="Only the first N packages (for a quick test)")
    parser.add_argument("--cache", default="", help="JSON-lines cache so an interrupted run can resume "
                                                     "(default: <out>/registry_cache.jsonl)")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with open(args.packages, newline="", encoding="utf-8") as handle:
        packages = [(r["package_manager"], r["package_name"]) for r in csv.DictReader(handle)]
    if args.limit:
        packages = packages[: args.limit]
    started = datetime.datetime.now(datetime.timezone.utc)

    # Results already fetched by an earlier, interrupted run are reused from the cache.
    cache_path = Path(args.cache) if args.cache else out / "registry_cache.jsonl"
    cached = {}
    if cache_path.exists():
        with open(cache_path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue  # a half-written last line from a crash
                cached[(record["ecosystem"], record["name"])] = record
    todo = [item for item in packages if item not in cached]
    print(f"Looking up {len(packages):,} packages ({len(packages) - len(todo):,} already in the cache)", flush=True)

    def work(item):
        ecosystem, name = item
        try:
            versions, info = FETCHERS[ecosystem](name)
        except Exception as error:  # one odd package should not stop the whole run
            versions, info = [], {"http_status": -2, "error": f"{type(error).__name__}: {error}"}
        return {"ecosystem": ecosystem, "name": name, "versions": versions, "info": info,
                "fetched_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}

    write_lock = threading.Lock()
    done = 0
    # One thread pool per registry, so the slow crates.io limit (1 request a second) never blocks the other registries.
    pools = {eco: ThreadPoolExecutor(max_workers=2 if eco == "cargo" else args.workers) for eco in FETCHERS}
    with open(cache_path, "a", encoding="utf-8") as cache_handle:
        futures = [pools[item[0]].submit(work, item) for item in todo]
        for future in as_completed(futures):
            record = future.result()
            if record["info"].get("http_status") in (200, 404, 410):  # failed lookups are retried on the next run
                with write_lock:
                    cache_handle.write(json.dumps(record) + "\n")
                    cache_handle.flush()
            cached[(record["ecosystem"], record["name"])] = record
            done += 1
            if done % 250 == 0:
                print(f"  {done:,} / {len(todo):,} packages", flush=True)
    for pool in pools.values():
        pool.shutdown()

    package_rows, version_rows = [], []
    for ecosystem, name in packages:
        record = cached[(ecosystem, name)]
        versions, info = record["versions"], record["info"]
        dates = sorted(d for _, d, _ in versions if isinstance(d, str) and d)
        package_rows.append({
            "package_manager": ecosystem, "package_name": name, "found": bool(versions),
            "versions_listed": len(versions), "first_release_at": dates[0] if dates else None,
            "latest_release_at": dates[-1] if dates else None,
            "fetched_at_utc": record["fetched_at_utc"], **info})
        for version, published, flagged in versions:
            version_rows.append({"package_manager": ecosystem, "package_name": name, "version_name": version,
                                 "published_at": published if isinstance(published, str) else None,
                                 "yanked_or_deprecated": flagged})

    with gzip.open(out / "registry_packages.csv.gz", "wt", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=PACKAGE_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(sorted(package_rows, key=lambda r: (r["package_manager"], r["package_name"])))
    with gzip.open(out / "registry_versions.csv.gz", "wt", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["package_manager", "package_name", "version_name", "published_at",
                                                    "yanked_or_deprecated"])
        writer.writeheader()
        writer.writerows(sorted(version_rows, key=lambda r: (r["package_manager"], r["package_name"], r["published_at"] or "")))

    summary = {}
    for row in package_rows:
        bucket = summary.setdefault(row["package_manager"], {"packages": 0, "found": 0, "not_found": 0, "errors": 0})
        bucket["packages"] += 1
        bucket["found" if row["found"] else "not_found"] += 1
        bucket["errors"] += int(row.get("http_status") not in (200, 404, 410))
    manifest = {"started_at_utc": started.isoformat(timespec="seconds"),
                "finished_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "user_agent": USER_AGENT, "packages_requested": len(packages), "versions_rows": len(version_rows),
                "by_ecosystem": summary,
                "endpoints": {"npm": ["https://registry.npmjs.org/<name>", "https://registry.npmjs.org/-/v1/search"],
                              "pypi": ["https://pypi.org/pypi/<name>/json"],
                              "cargo": ["https://crates.io/api/v1/crates/<name>",
                                        "https://crates.io/api/v1/crates/<name>/reverse_dependencies"],
                              "rubygems": ["https://rubygems.org/api/v1/versions/<name>.json",
                                           "https://rubygems.org/api/v1/gems/<name>.json",
                                           "https://rubygems.org/api/v1/gems/<name>/reverse_dependencies.json"]}}
    (out / "registry_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
