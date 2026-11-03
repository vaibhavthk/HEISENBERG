"""Golden regression test (tests/test_golden.py).

Runs the golden capture harness in --compare mode: every fixture's SARIF
and normalised ScanResult JSON must match the recorded goldens byte for
byte (after stripping volatile run ids/timestamps). Any capability change
must be a DELIBERATE golden update (scripts/golden_capture.py --capture).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_goldens_match() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO / "scripts" / "golden_capture.py"), "--compare"],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=str(REPO),
    )
    assert proc.returncode == 0, f"golden drift:\n{proc.stdout}\n{proc.stderr}"
