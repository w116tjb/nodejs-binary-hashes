#!/usr/bin/env python3
"""
node_hash_lookup.py — build an NGSIEM lookup CSV that maps Node.js executable
SHA256 hashes (as Falcon reports them in SHA256HashData) to Node.js versions.

Why this is needed
  Falcon hashes the executable on disk. Node.js publishes SHA256 sums for its
  release *archives*, not for the binary inside them — except on Windows, where
  win-x64/node.exe, win-x86/node.exe and win-arm64/node.exe are published as
  standalone files and listed directly in SHASUMS256.txt.

  So:
    * Windows  -> read hashes straight from SHASUMS256.txt (no download, cheap)
    * Linux / macOS -> download the official archive, verify it against
      SHASUMS256.txt, then hash bin/node inside it (archive is read in memory
      only; nothing is extracted to disk)

Output columns (lookup key = SHA256HashData):
  SHA256HashData, NodeVersion, NodeMajor, NodeMinor, NodePatch,
  NodePlatform, NodeReleaseDate, NodeLts, HashSource

Usage examples
  # Windows hashes for every release line >= 14, Linux x64/arm64 since 2025-01-01
  python3 node_hash_lookup.py -o node_binary_hashes.csv

  # Wider Linux coverage (bigger download), add macOS
  python3 node_hash_lookup.py --archive-since 2024-01-01 \
      --platforms win-x64 win-x86 win-arm64 linux-x64 linux-arm64 darwin-x64 darwin-arm64

  # Re-runs reuse --cache-dir, so only new releases are fetched

Not covered (these hashes will never match an official build):
  * node:*-alpine Docker images (compiled from source against musl)
  * distro packages (apt/dnf nodejs, NodeSource RPM/DEB), Homebrew bottles
  * Electron / VS Code / vendor apps that embed their own Node runtime
"""

import argparse
import concurrent.futures as cf
import csv
import hashlib
import json
import os
import re
import sys
import tarfile
import tempfile
import time
import urllib.request

DEFAULT_BASE = "https://nodejs.org/dist"
WIN_PLATFORMS = {"win-x64", "win-x86", "win-arm64"}
ARCHIVE_PLATFORMS = {"linux-x64", "linux-arm64", "linux-armv7l", "linux-ppc64le",
                     "linux-s390x", "darwin-x64", "darwin-arm64"}
VERSION_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def fetch(url, retries=3, timeout=60):
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "node-hash-lookup/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last}")


def parse_shasums(text):
    sums = {}
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            sums[parts[1].lstrip("*")] = parts[0]
    return sums


def cache_path(cache_dir, version, name):
    d = os.path.join(cache_dir, version)
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, name)


def hash_binary_in_archive(archive_bytes, member_suffix):
    """Return sha256 of the archive member ending with member_suffix (e.g. '/bin/node')."""
    with tempfile.TemporaryFile() as tf:
        tf.write(archive_bytes)
        tf.seek(0)
        with tarfile.open(fileobj=tf, mode="r:*") as tar:
            for m in tar:
                if m.isfile() and m.name.endswith(member_suffix) and m.name.count("/") == 2:
                    h = hashlib.sha256()
                    f = tar.extractfile(m)
                    for chunk in iter(lambda: f.read(1 << 20), b""):
                        h.update(chunk)
                    return h.hexdigest()
    return None


def process_version(rel, base, platforms, archive_since, cache_dir):
    version = rel["version"]
    m = VERSION_RE.match(version)
    if not m:
        return [], []
    major, minor, patch = m.groups()
    rows, warnings = [], []

    # SHASUMS256.txt (cached)
    sp = cache_path(cache_dir, version, "SHASUMS256.txt")
    if os.path.exists(sp):
        shasums_text = open(sp, encoding="utf-8").read()
    else:
        shasums_text = fetch(f"{base}/{version}/SHASUMS256.txt").decode("utf-8", "replace")
        with open(sp, "w", encoding="utf-8") as fh:
            fh.write(shasums_text)
    sums = parse_shasums(shasums_text)

    def row(sha, plat, source):
        return {
            "SHA256HashData": sha,
            "NodeVersion": f"{major}.{minor}.{patch}",
            "NodeMajor": major,
            "NodeMinor": minor,
            "NodePatch": patch,
            "NodePlatform": plat,
            "NodeReleaseDate": rel.get("date", ""),
            "NodeLts": rel["lts"] if isinstance(rel.get("lts"), str) else "",
            "HashSource": source,
        }

    for plat in platforms:
        if plat in WIN_PLATFORMS:
            sha = sums.get(f"{plat}/node.exe")
            if sha:
                rows.append(row(sha, plat, "SHASUMS256 standalone node.exe"))
            continue

        if plat not in ARCHIVE_PLATFORMS or rel.get("date", "") < archive_since:
            continue

        # Prefer .tar.xz (smaller); fall back to .tar.gz for older releases
        archive_name = None
        for ext in ("tar.xz", "tar.gz"):
            cand = f"node-{version}-{plat}.{ext}"
            if cand in sums:
                archive_name = cand
                break
        if not archive_name:
            continue

        bp = cache_path(cache_dir, version, f"{plat}.binsha")
        if os.path.exists(bp):
            cached = open(bp, encoding="utf-8").read().strip()
            if cached:
                rows.append(row(cached, plat, f"bin/node in {archive_name} (verified)"))
            continue

        try:
            data = fetch(f"{base}/{version}/{archive_name}", timeout=300)
        except RuntimeError as e:
            warnings.append(str(e))
            continue
        if hashlib.sha256(data).hexdigest() != sums[archive_name]:
            warnings.append(f"{archive_name}: archive hash does NOT match SHASUMS256 — skipped")
            continue
        sha = hash_binary_in_archive(data, "/bin/node")
        if sha:
            with open(bp, "w", encoding="utf-8") as fh:
                fh.write(sha)
            rows.append(row(sha, plat, f"bin/node in {archive_name} (verified)"))
        else:
            warnings.append(f"{archive_name}: bin/node not found in archive")

    return rows, warnings


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", "--output", default="node_binary_hashes.csv")
    ap.add_argument("--base-url", default=DEFAULT_BASE)
    ap.add_argument("--min-major", type=int, default=14,
                    help="lowest release line to include (default 14)")
    ap.add_argument("--platforms", nargs="+",
                    default=["win-x64", "win-x86", "win-arm64", "linux-x64", "linux-arm64"])
    ap.add_argument("--archive-since", default="2025-01-01",
                    help="only download Linux/macOS archives for releases on/after this date "
                         "(Windows hashes are always included; they need no download)")
    ap.add_argument("--cache-dir", default=".node_hash_cache")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()

    index = json.loads(fetch(f"{args.base_url}/index.json"))
    releases = []
    for rel in index:
        m = VERSION_RE.match(rel.get("version", ""))
        if m and int(m.group(1)) >= args.min_major:
            releases.append(rel)
    print(f"[*] {len(releases)} releases in scope (major >= {args.min_major})", file=sys.stderr)

    all_rows, all_warn = [], []
    with cf.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(process_version, r, args.base_url, args.platforms,
                          args.archive_since, args.cache_dir): r["version"] for r in releases}
        for i, fut in enumerate(cf.as_completed(futs), 1):
            v = futs[fut]
            try:
                rows, warns = fut.result()
                all_rows.extend(rows)
                all_warn.extend(warns)
            except Exception as e:  # noqa: BLE001
                all_warn.append(f"{v}: {e}")
            if i % 25 == 0:
                print(f"[*] {i}/{len(releases)} releases processed", file=sys.stderr)

    # De-duplicate on hash (a hash maps to exactly one build)
    seen, unique = set(), []
    for r in sorted(all_rows, key=lambda r: (int(r["NodeMajor"]), int(r["NodeMinor"]),
                                             int(r["NodePatch"]), r["NodePlatform"])):
        if r["SHA256HashData"] not in seen:
            seen.add(r["SHA256HashData"])
            unique.append(r)

    fields = ["SHA256HashData", "NodeVersion", "NodeMajor", "NodeMinor", "NodePatch",
              "NodePlatform", "NodeReleaseDate", "NodeLts", "HashSource"]
    with open(args.output, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(unique)

    print(f"[+] wrote {len(unique)} hash rows to {args.output}", file=sys.stderr)
    for wmsg in all_warn:
        print(f"[!] {wmsg}", file=sys.stderr)


if __name__ == "__main__":
    main()
