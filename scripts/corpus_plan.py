#!/usr/bin/env python3
"""Corpus growth planner (scripts/corpus_plan.py) - deterministic selection.

Reads the F-Droid index-v1.json and selects additional apps for the
measured base-rate corpus:

  * every N-th app of the alphabetically sorted index (namespace spread),
  * skipping packages already in the corpus,
  * with an APK size cap (small apps keep the corpus disk-friendly).

Output (/tmp/corpus-plan.txt): `apkName size sha256` rows for the
downloader. Deterministic: same index -> same plan.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

CORPUS = Path("/home/z/my-project/corpus")
INDEX = Path("/tmp/fdroid-index.json")
TARGET_EXTRA = 120  # candidates (some will fail download / be skipped)
STRIDE = 40  # namespace spread across the ~5169-app alphabetical list
SIZE_CAP = 8 * 1024 * 1024


def main() -> int:
    have = {p.stem for p in CORPUS.glob("*.apk")}
    data = json.loads(INDEX.read_text(encoding="utf-8"))
    apps = sorted(data["apps"], key=lambda a: a.get("packageName", ""))
    packages = data.get("packages", {})
    plan: list[tuple[str, int, str]] = []
    for offset in range(STRIDE):
        for index in range(offset, len(apps), STRIDE):
            app = apps[index]
            package = app.get("packageName", "")
            if not package or package in have:
                continue
            entries = packages.get(package)
            if not entries or not isinstance(entries, list):
                continue
            entry = entries[0]  # newest first
            apk_name = entry.get("apkName")
            size = int(entry.get("size") or 0)
            sha256 = str(entry.get("hash") or "")
            if not apk_name or size > SIZE_CAP:
                continue
            if any(apk_name == name for name, _, _ in plan):
                continue
            plan.append((apk_name, size, sha256))
            if len(plan) >= TARGET_EXTRA:
                break
        if len(plan) >= TARGET_EXTRA:
            break

    out = Path("/tmp/corpus-plan.txt")
    out.write_text(
        "\n".join(f"{name} {size} {sha256}" for name, size, sha256 in plan) + "\n",
        encoding="utf-8",
    )
    print(f"have: {len(have)} apps; planned: {len(plan)} candidates -> {out}")
    print(f"planned total size: {sum(s for _, s, _ in plan) / 1e6:.1f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
