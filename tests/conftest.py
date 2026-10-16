"""Test bootstrap: fresh cache dir per session + fixture paths."""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import zipfile

REPO = pathlib.Path(__file__).resolve().parents[1]

# Import the repo package even when not pip-installed.
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

# Isolated cache for every test session (facade reads this env var per call).
os.environ["HEISENBERG_CACHE"] = tempfile.mkdtemp(prefix="heisenberg-test-cache-")

# HERMETIC SUITE: pin the canonical zero-engine state so the tests never
# depend on (or fire) whatever real engines happen to be installed on the
# dev machine - CI installs none, a live-fire workstation may have all 11.
# tests/test_engines_real.py opts specific fake engines back IN via
# HEISENBERG_ENGINES_ALLOW inside its with_fakes fixture.
os.environ["HEISENBERG_HIDE_ENGINES"] = "1"

FIXTURE_APK = REPO / "fixtures" / "fake.apk"


def _ensure_fixture() -> pathlib.Path:
    if not FIXTURE_APK.exists():
        FIXTURE_APK.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(FIXTURE_APK, "w") as archive:
            archive.writestr("META-INF/dummy.txt", "heisenberg skeleton fixture\n")
    return FIXTURE_APK


_ensure_fixture()


import pytest  # noqa: E402


@pytest.fixture(scope="session")
def fixture_apk() -> pathlib.Path:
    return FIXTURE_APK


@pytest.fixture(scope="session")
def repo_root() -> pathlib.Path:
    return REPO


TESTS_DIR = REPO / "tests"
SYNTH_FIXTURES = {
    "demo_good": TESTS_DIR / "fixtures" / "demo-good.apk",
    "demo_bad": TESTS_DIR / "fixtures" / "demo-bad.apk",
    "unsigned": TESTS_DIR / "fixtures" / "unsigned.apk",
    "forged": TESTS_DIR / "fixtures" / "forged-local.apk",
}


def _ensure_synth_fixtures() -> None:
    missing = [p for p in SYNTH_FIXTURES.values() if not p.exists()]
    if not missing:
        return
    import subprocess

    subprocess.run(
        [sys.executable, str(REPO / "scripts" / "make_fixtures.py")],
        check=True,
        cwd=REPO,
        timeout=120,
    )


_ensure_synth_fixtures()


@pytest.fixture(scope="session")
def demo_good_apk() -> pathlib.Path:
    return SYNTH_FIXTURES["demo_good"]


@pytest.fixture(scope="session")
def demo_bad_apk() -> pathlib.Path:
    return SYNTH_FIXTURES["demo_bad"]


@pytest.fixture(scope="session")
def unsigned_apk() -> pathlib.Path:
    return SYNTH_FIXTURES["unsigned"]


@pytest.fixture(scope="session")
def forged_apk() -> pathlib.Path:
    return SYNTH_FIXTURES["forged"]
