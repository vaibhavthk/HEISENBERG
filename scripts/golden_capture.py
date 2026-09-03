"""Golden-file harness (scripts/golden_capture.py).

Two roles:
  1. capture  - snapshot the CURRENT pipeline's deterministic outputs
     (SARIF per fixture) into tests/golden/ as regression goldens.
  2. compare  - re-run and diff against the goldens.

Legacy note: the legacy analyzer in ./legacy had no runnable analysis core
(its web UI fabricated findings through a deterministic PRNG - see
docs/MIGRATION.md); the legacy golden tests/golden/fake.sarif.json is kept
under legacy/ as a schema-shape reference only. Our goldens are the
deterministic in-process pipeline's own outputs.

Volatile fields (run_id, timestamps, engine durations) are normalised
before comparison; everything else must match byte-for-byte.

Goldens are captured in the CANONICAL zero-engine state: this harness sets
``HEISENBERG_HIDE_ENGINES=1`` for the duration of a capture/compare run,
whatever engines happen to be installed on the dev machine (CI installs
none). Otherwise goldens would drift with the local engine set and the
regression signal would vanish.

Usage:
    python3 scripts/golden_capture.py --capture
    python3 scripts/golden_capture.py --compare
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

FIXTURES_DIR = REPO / "tests" / "fixtures"
GOLDEN_DIR = REPO / "tests" / "golden"
TARGETS = ("demo-good.apk", "demo-bad.apk", "unsigned.apk", "forged-local.apk")

VOLATILE_JSON_FIELDS = {"run_id", "created_at", "verified_at", "duration_ms", "path"}


def _pin_zero_engines() -> None:
    """Force the zero-engine canonical state for the whole process.

    Live-firing lesson: capturing goldens on a machine with real engines
    installed baked engine findings (and their engine-version-dependent
    output) into the goldens. The regression goldens are for the
    DETERMINISTIC in-process pipeline; engine behaviour is covered by
    tests/test_engines_real.py with its fake-binary contracts instead.
    """
    import os

    os.environ["HEISENBERG_HIDE_ENGINES"] = "1"
    os.environ.pop("HEISENBERG_ENGINES_ALLOW", None)


def _scan_sarif(fixture: Path) -> dict:
    import os

    os.environ["HEISENBERG_CACHE"] = tempfile.mkdtemp(prefix="heisenberg-golden-")
    _pin_zero_engines()
    from heisenberg import api
    from heisenberg.models.options import OutputFormat, ScanOptions
    from heisenberg.report import render as render_result

    result = api.scan(fixture, options=ScanOptions())
    return json.loads(render_result(result, OutputFormat.SARIF))


def _scan_json_normalised(fixture: Path) -> dict:
    import os

    os.environ["HEISENBERG_CACHE"] = tempfile.mkdtemp(prefix="heisenberg-golden-")
    _pin_zero_engines()
    from heisenberg import api
    from heisenberg.models.options import OutputFormat, ScanOptions
    from heisenberg.report import render as render_result

    result = api.scan(fixture, options=ScanOptions())
    doc = json.loads(render_result(result, OutputFormat.JSON))

    def strip(node):
        if isinstance(node, dict):
            return {k: strip(v) for k, v in node.items() if k not in VOLATILE_JSON_FIELDS}
        if isinstance(node, list):
            return [strip(v) for v in node]
        return node

    return strip(doc)


def capture() -> int:
    GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
    for name in TARGETS:
        fixture = FIXTURES_DIR / name
        if not fixture.exists():
            print(f"skip (missing fixture): {name}")
            continue
        sarif = _scan_sarif(fixture)
        (GOLDEN_DIR / f"{name}.sarif.json").write_text(
            json.dumps(sarif, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        doc = _scan_json_normalised(fixture)
        (GOLDEN_DIR / f"{name}.result.json").write_text(
            json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        print(f"captured goldens for {name} (tier {sarif['runs'][0]['properties']['tier']})")
    return 0


def compare() -> int:
    failures = []
    for name in TARGETS:
        sarif_golden = GOLDEN_DIR / f"{name}.sarif.json"
        json_golden = GOLDEN_DIR / f"{name}.result.json"
        fixture = FIXTURES_DIR / name
        if not fixture.exists() or not sarif_golden.exists():
            continue
        current = _scan_sarif(fixture)
        expected = json.loads(sarif_golden.read_text(encoding="utf-8"))
        if current != expected:
            failures.append(f"{name}: SARIF drift")
        if json_golden.exists():
            current_doc = _scan_json_normalised(fixture)
            expected_doc = json.loads(json_golden.read_text(encoding="utf-8"))
            if current_doc != expected_doc:
                failures.append(f"{name}: normalised ScanResult drift")
    if failures:
        print("GOLDEN MISMATCH:")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"goldens match ({len(TARGETS)} fixtures, SARIF + normalised JSON)")
    return 0


if __name__ == "__main__":
    if "--capture" in sys.argv:
        sys.exit(capture())
    sys.exit(compare())
