"""Pre-release caveat regressions (tests/test_release_caveats.py).

Two release-review findings, both fixed and pinned here:

1. The results cache MUST notice a changed available-engine set. A result
   cached under "no engines" must never be served after engines are
   installed (or vice versa) - the cache identity includes the engine-set
   fingerprint, so installation/removal invalidates it automatically.
2. Input validation is engine-INDEPENDENT. A corrupt/unreadable APK exits
   2 (the documented input/scan-error code) with zero engines AND with
   engines installed - it must never look like a completed clean scan.
   `batch` inherits the same rule per app without stopping the run.

Both tests run in LIVE unpinned mode (HEISENBERG_HIDE_ENGINES removed) -
the opposite of the hermetic session pin - with fake engines on PATH per
the test_engines_real.py pattern.
"""

from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess

import pytest

from heisenberg import api
from heisenberg.models.options import ScanOptions

REPO = pathlib.Path(__file__).resolve().parents[1]
TESTS = REPO / "tests"

FAKE_APKID_OK = (
    "#!/usr/bin/env python3\n"
    "import json, sys\n"
    "print(json.dumps({'results': {sys.argv[-1]: {'findings': []}}}))\n"
)

GARBAGE = b"this is definitely not a zip archive\n" * 8


def _corrupt_apk(tmp_path: pathlib.Path) -> pathlib.Path:
    """A .apk-suffixed file that is not a zip: container kind 'invalid'."""
    target = tmp_path / "corrupt.apk"
    target.write_bytes(GARBAGE)
    return target


def _live_env(tmp_path: pathlib.Path, extra_path: pathlib.Path | None = None) -> dict:
    """Subprocess env: LIVE mode (no hide pin), isolated cache, fakes on PATH."""
    env = dict(os.environ)
    env.pop("HEISENBERG_HIDE_ENGINES", None)  # live mode: engines resolve via PATH
    env["HEISENBERG_CACHE"] = str(tmp_path / "cache")
    if extra_path is not None:
        env["PATH"] = f"{extra_path}{os.pathsep}{env.get('PATH', '')}"
    return env


def _install_fake(tmp_path: pathlib.Path, name: str, source: str) -> pathlib.Path:
    fake_dir = tmp_path / "fakebin"
    fake_dir.mkdir(parents=True, exist_ok=True)
    script = fake_dir / name
    script.write_text(source, encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return fake_dir


def _packers_record(result) -> object:
    return next(r for r in result.engines_used if r.capability == "triage.packers")


# -- caveat 1: the cache must notice newly installed / removed engines -----


def test_cache_invalidated_when_engine_set_changes(
    demo_bad_apk, monkeypatch, tmp_path
) -> None:
    """scan -> install an engine -> scan the SAME apk: the new engine runs."""
    monkeypatch.delenv("HEISENBERG_HIDE_ENGINES", raising=False)  # live mode
    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("PATH", f"{tmp_path / 'emptybin'}")  # zero engines
    (tmp_path / "emptybin").mkdir(parents=True, exist_ok=True)
    options = ScanOptions()  # identical options on purpose: only the ENGINE SET differs

    before = api.scan(demo_bad_apk, options=options)
    assert _packers_record(before).status == "unavailable"

    fake_dir = _install_fake(tmp_path, "apkid", FAKE_APKID_OK)
    monkeypatch.setenv("PATH", str(fake_dir))  # apkid becomes "installed"

    after_install = api.scan(demo_bad_apk, options=options)
    record = _packers_record(after_install)
    assert record.status != "unavailable", "cached zero-engine result was served after install"
    assert record.tool == "apkid" and record.argv[0] == "apkid", (
        "the installed engine must actually be invoked, not cached away"
    )

    monkeypatch.setenv("PATH", f"{tmp_path / 'emptybin'}")  # engine removed again

    after_remove = api.scan(demo_bad_apk, options=options)
    assert _packers_record(after_remove).status == "unavailable", (
        "cached with-engine result was served after removal"
    )


def test_engine_set_fingerprint_tracks_availability(monkeypatch, tmp_path) -> None:
    """The workspace fingerprint changes iff the available set changes."""
    monkeypatch.delenv("HEISENBERG_HIDE_ENGINES", raising=False)
    monkeypatch.setenv("PATH", f"{tmp_path / 'emptybin'}")
    (tmp_path / "emptybin").mkdir(parents=True, exist_ok=True)

    none_fp = api._engine_set_fingerprint()
    assert none_fp == "noengines"

    fake_dir = _install_fake(tmp_path, "apkid", FAKE_APKID_OK)
    monkeypatch.setenv("PATH", str(fake_dir))
    one_fp = api._engine_set_fingerprint()
    assert one_fp.startswith("e") and one_fp != none_fp

    fake_dir2 = _install_fake(tmp_path / "more", "grype", "#!/usr/bin/env python3\nprint('9.9')\n")
    monkeypatch.setenv("PATH", f"{fake_dir2}{os.pathsep}{fake_dir}")
    two_fp = api._engine_set_fingerprint()
    assert two_fp != one_fp, "adding a second engine must change the fingerprint"


# -- caveat 2: corrupt input exits 2 regardless of the engine state --------


def test_corrupt_apk_exit_2_with_zero_engines(tmp_path) -> None:
    target = _corrupt_apk(tmp_path)
    proc = subprocess.run(
        ["heisenberg", "scan", str(target), "--format", "json"],
        capture_output=True, text=True, timeout=180,
        env=_live_env(tmp_path), cwd=str(REPO),
    )
    assert proc.returncode == 2, (
        f"corrupt input must exit 2 (input error), got {proc.returncode}"
    )
    doc = json.loads(proc.stdout)  # JSON still emitted on stdout, and ONLY JSON
    assert doc["container"]["kind"] in ("invalid", "unknown")
    assert doc["tier"] == 0
    assert doc["tier_reason"] == "container could not be examined"


def test_corrupt_apk_exit_2_with_engine_installed(tmp_path) -> None:
    """Same corrupt input with an engine INSTALLED: exit 2 is unchanged."""
    fake_dir = _install_fake(tmp_path, "apkid", FAKE_APKID_OK)
    target = _corrupt_apk(tmp_path)
    proc = subprocess.run(
        ["heisenberg", "scan", str(target), "--format", "json"],
        capture_output=True, text=True, timeout=180,
        env=_live_env(tmp_path, extra_path=fake_dir), cwd=str(REPO),
    )
    assert proc.returncode == 2, "engine presence must not change the input-error exit code"
    doc = json.loads(proc.stdout)
    assert doc["container"]["kind"] in ("invalid", "unknown")


def test_valid_apk_still_exit_0_in_live_zero_engine_mode(demo_good_apk, tmp_path) -> None:
    """The fix must not turn honest EXAMINED scans into input errors."""
    proc = subprocess.run(
        ["heisenberg", "scan", str(demo_good_apk), "--format", "json"],
        capture_output=True, text=True, timeout=180,
        env=_live_env(tmp_path), cwd=str(REPO),
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["container"]["kind"] == "apk"


def test_batch_corrupt_apk_exit_2_but_batch_continues(tmp_path, demo_good_apk) -> None:
    """One corrupt app costs exit 2 (zero engines) - the others still scan."""
    batch_dir = tmp_path / "batch"
    batch_dir.mkdir()
    (batch_dir / "corrupt.apk").write_bytes(GARBAGE)
    (batch_dir / "good.apk").write_bytes(demo_good_apk.read_bytes())
    csv_path = tmp_path / "batch.csv"

    proc = subprocess.run(
        ["heisenberg", "batch", str(batch_dir), "--csv", str(csv_path)],
        capture_output=True, text=True, timeout=300,
        env=_live_env(tmp_path), cwd=str(REPO),
    )
    assert proc.returncode == 2, "corrupt app in batch must produce exit 2 with zero engines"
    assert csv_path.exists(), "the batch must still record every app it scanned"
    rows = csv_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(rows) == 3  # header + corrupt.apk + good.apk (sorted)
    corrupt_row = next(row for row in rows[1:] if "corrupt.apk" in row)
    good_row = next(row for row in rows[1:] if "good.apk" in row)
    assert "could not be examined" in corrupt_row
    assert "built to evade" in good_row or ",2," in good_row  # the valid app still scanned


@pytest.mark.parametrize("kind_fixtures", ["plain-zip"], ids=["examined-container"])
def test_plain_zip_is_examined_not_input_error(tmp_path, kind_fixtures) -> None:
    """A VALID zip (no AndroidManifest) is examined - exit 0, not exit 2."""
    import zipfile

    target = tmp_path / "plain.zip"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("META-INF/dummy.txt", "not an apk, but a valid zip\n")
    proc = subprocess.run(
        ["heisenberg", "scan", str(target), "--format", "json"],
        capture_output=True, text=True, timeout=180,
        env=_live_env(tmp_path), cwd=str(REPO),
    )
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    assert doc["container"]["kind"] == "zip"
