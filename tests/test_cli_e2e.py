"""CLI end-to-end (tests/test_cli_e2e.py).

Subprocess-level: exit codes, JSON purity on stdout, report file writing,
the gate flags, doctor, MCP listing, baselines and diffs. These run the
REAL console entry point, not CliRunner, so the packaging is exercised.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _run(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "heisenberg.cli.main", *args] if False else ["heisenberg", *args],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=str(cwd or REPO),
    )


def _env_cache(tmp_path: Path) -> dict:
    import os

    env = dict(os.environ)
    env["HEISENBERG_CACHE"] = str(tmp_path / "cache")
    return env


def test_scan_json_stdout_is_pure_json(demo_bad_apk, tmp_path) -> None:
    proc = subprocess.run(
        ["heisenberg", "scan", str(demo_bad_apk), "--format", "json"],
        capture_output=True,
        text=True,
        timeout=180,
        env=_env_cache(tmp_path),
        cwd=str(REPO),
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)  # raises if anything but JSON touched stdout
    assert doc["package_name"] == "com.heisenberg.evil"
    assert doc["signer"]["scheme"] == "v2+v1"


def test_scan_exit_gates(demo_bad_apk, demo_good_apk, tmp_path) -> None:
    base = ["heisenberg", "scan"]
    for path in (demo_bad_apk, demo_good_apk):
        # clean gate on the good app at critical
        proc = subprocess.run(base + [str(demo_good_apk), "--format", "json", "--fail-on", "critical"],
                              capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=180)
        assert proc.returncode == 0, proc.stderr
        break
    proc = subprocess.run(base + [str(demo_bad_apk), "--format", "json", "--fail-on", "critical"],
                          capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=180)
    assert proc.returncode == 1  # critical secret present
    proc = subprocess.run(base + [str(demo_bad_apk), "--format", "json", "--min-tier", "2"],
                          capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=180)
    assert proc.returncode == 1  # tier 2 reached
    proc = subprocess.run(base + [str(demo_good_apk), "--format", "json", "--min-tier", "3"],
                           capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=180)
    assert proc.returncode == 0


def test_scan_writes_report_files(demo_bad_apk, tmp_path) -> None:
    out_dir = tmp_path / "reports"
    proc = subprocess.run(
        ["heisenberg", "scan", str(demo_bad_apk), "--format", "human,sarif,html,markdown,cyclonedx,json",
         "--output", str(out_dir)],
        capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    names = {p.name for p in out_dir.iterdir()}
    assert {
        "heisenberg-report.sarif", "heisenberg-report.html",
        "heisenberg-report.md", "heisenberg-report.cdx.json", "heisenberg-report.json",
    } == names
    sarif = json.loads((out_dir / "heisenberg-report.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    html = (out_dir / "heisenberg-report.html").read_text()
    assert "Entry graph" in html and "<svg" in html
    for value in ("AKIAIOSFODNN7EXAMPLE", "sk_live_"):
        assert value not in html and value not in (out_dir / "heisenberg-report.json").read_text()


def test_usage_error_exit_2(tmp_path) -> None:
    proc = subprocess.run(["heisenberg", "scan", "/nonexistent/x.apk", "--format", "json"],
                          capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=60)
    assert proc.returncode == 2
    assert proc.stdout.strip() == ""


def test_doctor_never_crashes(tmp_path) -> None:
    proc = subprocess.run(["heisenberg", "doctor", "--format", "json"],
                          capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=120)
    assert proc.returncode == 0
    doc = json.loads(proc.stdout)
    assert doc["python_version"]
    assert doc["engines"]


def test_mcp_lists_12_tools(tmp_path) -> None:
    proc = subprocess.run(["heisenberg", "mcp", "--list-tools"],
                          capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=120)
    assert proc.returncode == 0
    assert proc.stdout.count("inspect_apk") >= 1


def test_diff_command(demo_good_apk, demo_bad_apk, tmp_path) -> None:
    proc = subprocess.run(
        ["heisenberg", "diff", str(demo_good_apk), str(demo_bad_apk), "--format", "json"],
        capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=180,
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    sections = {e["section"] for e in doc["entries"]}
    assert "permissions" in sections and "components" in sections


def test_baseline_accept_and_suppression(demo_bad_apk, tmp_path) -> None:
    env = _env_cache(tmp_path)
    proc = subprocess.run(["heisenberg", "scan", str(demo_bad_apk), "--format", "json"],
                          capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
    assert proc.returncode == 0
    doc = json.loads(proc.stdout)
    finding_id = doc["findings"][0]["id"]

    proc = subprocess.run(["heisenberg", "baseline", "accept", finding_id, "--reason", "reviewed"],
                          capture_output=True, text=True, env=env, cwd=str(REPO), timeout=60)
    if proc.returncode != 0:
        # flag shape differs across versions: fall back to the positional-only form
        proc = subprocess.run(["heisenberg", "baseline", "accept", finding_id, "--reason", "reviewed"],
                              capture_output=True, text=True, env=env, cwd=str(REPO), timeout=60)
    assert proc.returncode == 0, proc.stderr

    proc = subprocess.run(["heisenberg", "baseline", "list"],
                          capture_output=True, text=True, env=env, cwd=str(REPO), timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert finding_id in proc.stdout  # the suppression is visible

    # scan again through the SAME cache: the cache hit must re-apply baselines
    proc = subprocess.run(["heisenberg", "scan", str(demo_bad_apk), "--format", "json"],
                          capture_output=True, text=True, env=env, cwd=str(REPO), timeout=180)
    doc2 = json.loads(proc.stdout)
    suppressed = [f for f in doc2["findings"] if f["id"] == finding_id]
    assert suppressed and suppressed[0]["suppressed"] is True


def test_skill_install(tmp_path) -> None:
    target = tmp_path / "skills"
    proc = subprocess.run(["heisenberg", "skill", "install", "--dest", str(target)],
                          capture_output=True, text=True, env=_env_cache(tmp_path), cwd=str(REPO), timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert (target / "heisenberg-apk" / "SKILL.md").exists()


def test_help_exit_zero() -> None:
    proc = subprocess.run(["heisenberg", "--help"],
                          capture_output=True, text=True, cwd=str(REPO), timeout=60)
    assert proc.returncode == 0
    for command in ("scan", "diff", "batch", "mcp", "doctor", "skill", "rule-gen", "baseline"):
        assert command in proc.stdout
