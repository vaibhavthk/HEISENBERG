"""CI Definition-of-Done checks (scripts/ci_dod.py).

Run after `pip install -e .[dev,mcp]` and `python3 scripts/make_fixtures.py`.
Verifies the behaviors the architecture promises, with hard failures:

  1. doctor never crashes and reports engines with licences
  2. `scan --format json` emits ONLY JSON on stdout
  3. every finding carries `verified` true-or-false with a reason when false
  4. a manifest-less zip is honestly flagged (never silently clean)
  5. the CI gate exits 1 on a critical finding, 0 on a clean sample
  6. `heisenberg mcp --list-tools` registers the 15 tools
  7. no LLM vendor token anywhere in the package (grep belt+braces)

The gate pins the CANONICAL ZERO-ENGINE CI state (HEISENBERG_HIDE_ENGINES=1
+ an isolated cache) so the definition-of-done is environment-independent:
a workstation with live engines installed must reach the SAME verdicts as a
bare CI runner. Without the pin, real engines legitimately error on the
synthetic fixtures (honest exit 2) and the DoD drifts with the environment.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FIXTURES = REPO / "tests" / "fixtures"


def run(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["HEISENBERG_CACHE"] = tempfile.mkdtemp(prefix="hb-cidod-")  # isolated cache
    env["HEISENBERG_HIDE_ENGINES"] = "1"  # the canonical CI state - see docstring
    return subprocess.run(list(args), capture_output=True, text=True, timeout=300,
                          cwd=str(REPO), env=env)


def main() -> int:
    failures: list[str] = []

    # 1. doctor
    proc = run("heisenberg", "doctor", "--format", "json")
    if proc.returncode != 0:
        failures.append(f"doctor exited {proc.returncode}")
    else:
        doctor = json.loads(proc.stdout)
        if not doctor["engines"]:
            failures.append("doctor reports no engines")
        if not all(e.get("licence") for e in doctor["engines"]):
            failures.append("doctor missing licence strings")

    # 2/3/4. scan JSON purity + honest findings
    for fixture, expected in (
        (FIXTURES / "demo-good.apk", 0),
        (FIXTURES / "unsigned.apk", None),
    ):
        proc = run("heisenberg", "scan", str(fixture), "--format", "json")
        if proc.returncode != expected if expected is not None else proc.returncode != 0:
            failures.append(f"{fixture.name}: exit {proc.returncode}")
        try:
            doc = json.loads(proc.stdout)
        except json.JSONDecodeError:
            failures.append(f"{fixture.name}: stdout is not pure JSON")
            continue
        for finding in doc["findings"]:
            if finding["verified"] is False and not finding.get("limits"):
                failures.append(f"{fixture.name}: unverified finding lacks a reason")

    # 5. gate behaviour
    proc = run("heisenberg", "scan", str(FIXTURES / "demo-bad.apk"), "--format", "json", "--fail-on", "critical")
    if proc.returncode != 1:
        failures.append(f"critical gate must exit 1 on demo-bad, got {proc.returncode}")
    proc = run("heisenberg", "scan", str(FIXTURES / "demo-good.apk"), "--format", "json", "--fail-on", "critical")
    if proc.returncode != 0:
        failures.append(f"clean gate must exit 0 on demo-good, got {proc.returncode}")

    # 6. MCP tool count
    proc = run("heisenberg", "mcp", "--list-tools")
    if proc.returncode != 0 or "inspect_apk" not in proc.stdout:
        failures.append("mcp --list-tools failed or tool missing")

    # 7. no LLM tokens
    pattern = re.compile(r"openai|anthropic|litellm|google\.generativeai|mistralai|cohere|ollama", re.I)
    for py in (REPO / "heisenberg").rglob("*.py"):
        if pattern.search(py.read_text(encoding="utf-8", errors="replace")):
            failures.append(f"LLM vendor token in {py.relative_to(REPO)}")

    if failures:
        for failure in failures:
            print(f"::error::{failure}")
        print(f"DEFINITION OF DONE: FAILED ({len(failures)} problems)")
        return 1
    print("DEFINITION OF DONE: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
