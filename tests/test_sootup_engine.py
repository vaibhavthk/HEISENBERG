"""SootUp adapter wiring tests (tests/test_sootup_engine.py).

No real JVM or SootUp install is needed: the FAKE `java` executable plus a
FAKE engine install (runner jar marker + version file + platforms dir)
drive the REAL adapter end-to-end - subprocess invocation, JSON contract
harvest, tier-3 taint findings, evidence verification, ledger coverage, and
the Tier Law binding on measured engine rules (a measured liar path can
never raise the tier, however solver-verified it was).
"""

from __future__ import annotations

import json
import pathlib
import stat

import pytest

from heisenberg import api
from heisenberg.models.options import ScanOptions

FAKE_JAVA = (
    "#!/usr/bin/env python3\n"
    "import json, sys\n"
    "args = sys.argv[1:]\n"
    "apk = args[args.index('--apk') + 1] if '--apk' in args else '?'\n"
    "doc = json.dumps({\n"
    "  'tool': 'sootup', 'contract': 1, 'apk': apk, 'api_level': 34,\n"
    "  'classes_total': 9, 'app_classes': 9, 'methods_with_bodies': 12,\n"
    "  'source_sites': 2, 'solver': 'ifds-heros', 'callgraph': 'cha',\n"
    "  'sanitisers': 8, 'seconds': 1.0,\n"
    "  'findings': [{\n"
    "    'source': '<android.telephony.TelephonyManager: java.lang.String getDeviceId()>@<L: void a()>#1',\n"
    "    'source_label': 'device identifier',\n"
    "    'source_method': '<L: void a()>', 'source_stmt': 1,\n"
    "    'sink': '<java.net.URL: java.net.URLConnection openConnection()>',\n"
    "    'sink_label': 'network',\n"
    "    'sink_method': '<L: void b()>', 'sink_stmt': 5,\n"
    "    'path': ['<L: void a()>', '<L: void b()>']}]})\n"
    "print(doc)\n"
)

FAKE_JAVA_ANGRY = (
    "#!/usr/bin/env python3\n"
    "import sys\n"
    "sys.stderr.write('sootup-runner: analysis failed: boom\\n')\n"
    "sys.exit(4)\n"
)


@pytest.fixture()
def sootup_env(monkeypatch, tmp_path):
    """Fake engine install + fake java binary; the adapter opts itself in."""

    def _install(java_source: str = FAKE_JAVA) -> pathlib.Path:
        home = tmp_path / "sootup-home"
        (home / "lib").mkdir(parents=True, exist_ok=True)
        (home / "lib" / "sootup-taint-runner.jar").write_bytes(b"fake-runner-jar-marker")
        (home / "platforms" / "android-34").mkdir(parents=True, exist_ok=True)
        (home / "platforms" / "android-34" / "android.jar").write_bytes(b"fake-android-jar")
        (home / "sootup.version").write_text("4.0.0\n", encoding="utf-8")
        monkeypatch.setenv("HEISENBERG_SOOTUP_HOME", str(home))

        fake_bin = tmp_path / "fakebin"
        fake_bin.mkdir(parents=True, exist_ok=True)
        script = fake_bin / "java"
        script.write_text(java_source, encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
        monkeypatch.setenv("PATH", f"{fake_bin}{__import__('os').pathsep}/usr/bin:/bin")
        # re-enable ONLY sootup through the hermetic zero-engine pin
        monkeypatch.setenv("HEISENBERG_ENGINES_ALLOW", "sootup")
        return home

    return _install


def _record(result, capability_id: str = "taint.dataflow"):
    return next(r for r in result.engines_used if r.capability == capability_id)


def _ledger_entry(result, capability_id: str = "taint.dataflow"):
    return next(e for e in result.ledger.entries if e.capability == capability_id)


# -- the tier-3 promise: verified dataflow reaches tier 3 --------------------


def test_sootup_taint_path_reaches_tier_3(sootup_env, demo_bad_apk) -> None:
    sootup_env()
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=81))

    record = _record(result)
    assert record.tool == "sootup"
    assert record.status == "ok"
    assert record.argv[0] == "java"
    assert "--apk" in record.argv
    assert record.version == "sootup 4.0.0"
    assert _ledger_entry(result).status == "covered"

    taint = next(
        f for f in result.findings if f.rule == "HBS-ENG-SOOTUP-TAINT-NETWORK"
    )
    assert taint.tier_contribution == 3, "solver-verified dataflow: the ONE engine allowed 3"
    assert taint.verified, "the dump line must re-verify on disk"
    assert taint.severity.value == "high"
    assert taint.masvs == ("MASVS-PRIVACY-1",)
    assert taint.m1_m10 == ("M5",)
    assert taint.evidence.artifact == "engines/sootup/findings.txt"
    assert taint.base_rate is None, "unmeasured: honestly None, never invented"

    assert result.tier.value == 3, "demonstrated dataflow lifts the verdict to tier 3"
    assert "verified" in result.tier_reason


def test_sootup_sanitised_and_storage_labels_map_differently() -> None:
    """Unit slice over the harvest: sink labels drive masvs/m10/severity."""
    from heisenberg.core import engine_findings as harvest

    raw = json.dumps(
        {
            "tool": "sootup",
            "findings": [
                {
                    "source": "<x> @ <m1>#1",
                    "source_label": "device identifier",
                    "source_method": "<m1>",
                    "source_stmt": 1,
                    "sink": "<android.content.SharedPreferences$Editor: void putString(...)>",
                    "sink_label": "local storage",
                    "sink_method": "<m2>",
                    "sink_stmt": 9,
                    "path": ["<m1>", "<m2>"],
                }
            ],
        }
    )
    out = harvest.from_sootup(raw)
    assert len(out.findings) == 1
    finding = out.findings[0]
    assert finding.rule == "HBS-ENG-SOOTUP-TAINT-LOCAL-STORAGE"
    assert finding.masvs == ("MASVS-STORAGE-2",)
    assert finding.severity.value == "medium"
    assert "sootup:" in out.dump_lines[0]
    assert "putString" in out.dump_lines[0]


# -- honest degradation -------------------------------------------------------


def test_sootup_missing_install_is_not_checked_never_crash(
    monkeypatch, demo_bad_apk
) -> None:
    monkeypatch.setenv("HEISENBERG_SOOTUP_HOME", str(monkeypatch._tmp_path)) if hasattr(
        monkeypatch, "_tmp_path"
    ) else None
    import tempfile

    monkeypatch.setenv("HEISENBERG_SOOTUP_HOME", tempfile.mkdtemp())
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=82))
    record = _record(result)
    assert record.status == "unavailable"
    entry = _ledger_entry(result)
    assert entry.status == "not_checked"
    assert result.tier.value < 3


def test_sootup_runner_crash_is_engine_error(sootup_env, demo_bad_apk) -> None:
    sootup_env(FAKE_JAVA_ANGRY)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=83))
    record = _record(result)
    assert record.status == "error", "an analysis crash is an error, never a fake clean"
    assert record.exit_code == 4
    entry = _ledger_entry(result)
    assert entry.status == "partial"
    assert "sootup-runner" in (entry.reason or "")


# -- the Tier Law binds engine rules too --------------------------------------


def test_measured_sootup_liar_can_never_raise_tier(
    sootup_env, demo_bad_apk, tmp_path, monkeypatch
) -> None:
    """The anti-inflation law extends to engine findings.

    Measure the taint-path rule as firing on 3/10 legitimate corpus apps
    (the exact shape of the KISS-launcher live fire); after that, the same
    verified path can no longer raise the tier - the finding carries the
    measured rate and LAW 1 stops it. Unmeasured rules stay honest None.
    """
    cache = tmp_path / "rates-cache"
    monkeypatch.setenv("HEISENBERG_CACHE", str(cache))
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "base-rates.json").write_text(
        json.dumps(
            {
                "label": "legit-2026",
                "measured_at": "2026-12-25T00:00:00Z",
                "rates": {
                    "HBS-ENG-SOOTUP-TAINT-NETWORK": {
                        "fires_on": 3,
                        "corpus_size": 10,
                        "measured_at": "2026-12-25T00:00:00Z",
                        "corpus_label": "legit-2026",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    sootup_env()

    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=84))
    taint = next(f for f in result.findings if f.rule == "HBS-ENG-SOOTUP-TAINT-NETWORK")
    assert taint.base_rate is not None, "the measured rate is attached to the engine finding"
    assert taint.base_rate.fires_on == 3
    assert taint.base_rate.corpus_size == 10
    assert result.tier.value < 3, "LAW 1: a measured liar never raises the tier - even tier-3 paths"


# -- determinism ---------------------------------------------------------------


def test_sootup_findings_deterministic_across_runs(sootup_env, demo_bad_apk) -> None:
    from heisenberg.report import jsonr

    sootup_env()
    first = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=85))
    second = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=85))
    assert jsonr.render(first) == jsonr.render(second)


# -- the fake java contract itself (what the adapter must invoke) --------------


def test_sootup_adapter_contract_bytes(sootup_env, demo_bad_apk) -> None:
    sootup_env()
    api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=86))
    record = _record(api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=86)))
    argv = list(record.argv)
    assert "heisenberg.sootup.TaintRunner" in argv
    assert any(a.startswith("-Xmx") for a in argv), "the JVM heap cap is part of the contract"
    assert "--watchdog" in argv, "the runner gets an internal watchdog before the timeout"
    assert "--platforms" in argv
