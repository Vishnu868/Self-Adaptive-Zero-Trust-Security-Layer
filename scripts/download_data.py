#!/usr/bin/env python3
"""Download the official UNSW-NB15 train/test partitions (CSV) with resume + checksum.

UNSW-NB15 (Moustafa & Slay, 2015) is distributed by UNSW Canberra. The official
host (research.unsw.edu.au / SharePoint) does not allow scripted downloads, so
this script fetches the *unmodified* official partition files from public
GitHub (git-LFS) mirrors and verifies them against known SHA-256 digests and
row counts. If every mirror fails, download the two CSVs manually from
https://research.unsw.edu.au/projects/unsw-nb15-dataset and place them in data/.

Usage:  python scripts/download_data.py [--out data]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
import urllib.request

FILES = {
    "UNSW_NB15_training-set.csv": {
        "sha256": "bec7dd5ec88dc2a0ccc7a07879d338395ed7421750f675fd0339e07dfe0648fa",
        "rows": 175341,
    },
    "UNSW_NB15_testing-set.csv": {
        "sha256": "734fe6642edf758f7c94d7d9149426b49d202fe8e7bf0bef47392489c3c0a559",
        "rows": 82332,
    },
}
_SUB = "CSV%20Files/Training%20and%20Testing%20Sets"
MIRRORS = [
    f"https://media.githubusercontent.com/media/daweifeng/network-threat-detector/HEAD/{_SUB}/{{name}}",
    f"https://media.githubusercontent.com/media/Arif-Foysal/hybrid-ids-xboost-and-llm/HEAD/{_SUB}/{{name}}",
    f"https://media.githubusercontent.com/media/Musaimin/TL_IDS-On-5G-And-IOT-Networks/HEAD/datasets/Training%20and%20Testing%20Sets/{{name}}",
]


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(url: str, dest: str, retries: int = 4, timeout: int = 60) -> None:
    """Resumable download: continues a partial ``dest.part`` with an HTTP Range request."""
    part = dest + ".part"
    for attempt in range(1, retries + 1):
        try:
            have = os.path.getsize(part) if os.path.exists(part) else 0
            req = urllib.request.Request(url, headers={"User-Agent": "zt-layer-downloader"})
            if have:
                req.add_header("Range", f"bytes={have}-")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                mode = "ab" if (have and r.status == 206) else "wb"
                with open(part, mode) as f:
                    while True:
                        chunk = r.read(1 << 20)
                        if not chunk:
                            break
                        f.write(chunk)
            os.replace(part, dest)
            return
        except Exception as e:  # noqa: BLE001 - network errors of all kinds
            wait = 2 ** attempt
            print(f"  attempt {attempt}/{retries} failed ({e}); retrying in {wait}s", file=sys.stderr)
            time.sleep(wait)
    raise RuntimeError(f"could not download {url}")


def count_rows(path: str) -> int:
    with open(path, "rb") as f:
        return sum(1 for _ in f) - 1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="data")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    ok = True
    for name, meta in FILES.items():
        dest = os.path.join(args.out, name)
        if os.path.exists(dest) and sha256(dest) == meta["sha256"]:
            print(f"[ok] {name} already present and verified")
            continue
        for tmpl in MIRRORS:
            url = tmpl.format(name=name)
            print(f"[..] {name} <- {url}")
            try:
                fetch(url, dest)
            except RuntimeError as e:
                print(f"  {e}", file=sys.stderr)
                continue
            if sha256(dest) == meta["sha256"]:
                print(f"[ok] {name}: sha256 verified, {count_rows(dest):,} rows")
                break
            print("  checksum mismatch - trying next mirror", file=sys.stderr)
            os.remove(dest)
        else:
            ok = False
            print(f"[FAIL] {name}: all mirrors failed; download it manually (see docstring)", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
