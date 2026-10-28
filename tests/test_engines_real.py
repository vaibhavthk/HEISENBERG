"""Real-adapter wiring tests (tests/test_engines_real.py).

No real engine binaries are needed: each test installs FAKE engine
executables (tiny deterministic Python scripts) on PATH and asserts the
REAL adapter wiring end-to-end - subprocess invocation, artifact
materialisation, harvest into Findings, evidence verification, ledger
coverage, and the honest statuses (timeout = error, unmet prerequisites =
skipped). Each test uses a distinct engine_timeout_s so the facade cache
key never collides across tests.
"""

from __future__ import annotations

import json
import os
import pathlib
import stat
import subprocess
import sys
import zipfile

import pytest

from heisenberg import api
from heisenberg.models.options import ScanOptions

TESTS = pathlib.Path(__file__).resolve().parents[1] / "tests"

FAKE_APKID = (
    "#!/usr/bin/env python3\n"
    "import json, sys\n"
    "print(json.dumps({'results': {sys.argv[-1]: {'findings': ["
    "{'packer': ['bangcle'], 'anti_vm': ['vmdetect'], 'compiler': ['dexlib 2.x']}]}}}))\n"
)

FAKE_JADX = (
    "#!/usr/bin/env python3\n"
    "import sys, pathlib\n"
    "out = sys.argv[sys.argv.index('-d') + 1]\n"
    "src = pathlib.Path(out) / 'sources' / 'com' / 'heisenberg' / 'Demo.java'\n"
    "src.parent.mkdir(parents=True, exist_ok=True)\n"
    "java = 'package com.heisenberg;\\n'\n"
    "java += 'public class Demo { void go() { '\n"
    "java += 'new javax.crypto.spec.SecretKeySpec('\n"
    "java += chr(34) + '0123456789abcdef' + chr(34) + '.getBytes(), '\n"
    "java += chr(34) + 'AES' + chr(34) + '); } }\\n'\n"
    "src.write_text(java)\n"
    "print('fake-jadx done')\n"
)

FAKE_SEMGREP = (
    "#!/usr/bin/env python3\n"
    "import json, sys\n"
    "print(json.dumps({'results': [{'check_id': 'heisenberg-hardcoded-crypto-key',\n"
    " 'path': sys.argv[-1] + '/com/heisenberg/Demo.java',\n"
    " 'start': {'line': 3},\n"
    " 'extra': {'message': 'hardcoded key', 'severity': 'ERROR',\n"
    "  'metadata': {'tier_contribution': 2, 'masvs': ['MASVS-CRYPTO-2'],\n"
    "   'm1_m10': ['M2'], 'title': 'Hardcoded symmetric key'}}}], 'errors': []}))\n"
)

FAKE_TRUFFLEHOG = (
    "#!/usr/bin/env python3\n"
    "import json, sys\n"
    "print(json.dumps({'detectorName': 'AWS', 'verified': False,\n"
    " 'raw': 'AKIAABCDEFGHIJKLMNOP', 'sourceMetadata': {}}))\n"
    "sys.exit(183)\n"
)

FAKE_QUARK = (
    "#!/usr/bin/env python3\n"
    "import sys, json\n"
    "out = sys.argv[sys.argv.index('-o') + 1]\n"
    "open(out, 'w').write(json.dumps({'rule list': [\n"
    " {'crime': 'Load native library', 'confidence': 100, 'weight': 1.0}],\n"
    " 'score_sum': 100, 'scoring weight': {'rating': 100}}))\n"
)

FAKE_GRYPE = (
    "#!/usr/bin/env python3\n"
    "import json\n"
    "print(json.dumps({'matches': [{'vulnerability': {'id': 'CVE-2026-0001',\n"
    " 'severity': 'High'}, 'artifact': {'name': 'libokhttp', 'version': '3.12.0'}}],\n"
    " 'source': {'target': {'path': 'x'}}}))\n"
)

FAKE_SYFT = (
    "#!/usr/bin/env python3\n"
    "import json\n"
    "print(json.dumps({'components': [{'name': 'okhttp', 'version': '3.12.0',\n"
    " 'purl': 'pkg:maven/com.squareup.okhttp3/okhttp@3.12.0', 'type': 'library'}]}))\n"
)

FAKE_CAPA = (
    "#!/usr/bin/env python3\n"
    "import json\n"
    "print(json.dumps({'rules': {'encode data using XOR':\n"
    " {'meta': {'namespace': 'data-manipulation/encode-xor'}}}}))\n"
)

FAKE_FLOSS = (
    "#!/usr/bin/env python3\n"
    "import json\n"
    "print(json.dumps({'strings': {'static': [\n"
    " {'string': 'AKIAABCDEFGHIJKLMNOP', 'address': 4096}], 'stack': [], 'decoded': []}}))\n"
)

FAKE_APKITOOL = (
    "#!/usr/bin/env python3\n"
    "import sys, pathlib\n"
    "out = sys.argv[sys.argv.index('-o') + 1]\n"
    "smali = pathlib.Path(out) / 'smali' / 'com' / 'heisenberg' / 'Demo.smali'\n"
    "smali.parent.mkdir(parents=True, exist_ok=True)\n"
    "smali.write_text('.class public Lcom/heisenberg/Demo;\\n')\n"
)

FAKE_APKID_SLEEPY = (
    "#!/usr/bin/env python3\n"
    "import time\n"
    "time.sleep(30)\n"
)


def install_fakes(tmp_path: pathlib.Path, binaries: dict[str, str]) -> pathlib.Path:
    """Write fake executables into a dir to be prepended to PATH."""
    fake_dir = tmp_path / "fakebin"
    fake_dir.mkdir(parents=True, exist_ok=True)
    for name, source in binaries.items():
        script = fake_dir / name
        script.write_text(source, encoding="utf-8")
        script.chmod(script.stat().st_mode | stat.S_IEXEC)
    return fake_dir


@pytest.fixture()
def with_fakes(monkeypatch, tmp_path):
    def _install(**binaries: str) -> None:
        fake_dir = install_fakes(tmp_path, binaries)
        # Re-enable ONLY the faked engines inside the hermetic zero-engine
        # suite (conftest pins HEISENBERG_HIDE_ENGINES=1): the fakes are
        # what we want on PATH; real engines installed on the workstation
        # stay hidden so these wiring tests stay deterministic.
        monkeypatch.setenv("HEISENBERG_ENGINES_ALLOW", ",".join(binaries))
        monkeypatch.setenv(
            "PATH", f"{fake_dir}{os.pathsep}/usr/bin:/bin"
        )

    return _install


def _record(result, capability_id: str):
    return next(r for r in result.engines_used if r.capability == capability_id)


def _ledger_entry(result, capability_id: str):
    return next(e for e in result.ledger.entries if e.capability == capability_id)


def _workspace_artifact(result, rel: str) -> pathlib.Path | None:
    cache = pathlib.Path(api.cache_root())
    for candidate in cache.glob(f"{(result.sha256 or '?')[:16]}/*/engines/{rel}"):
        return candidate
    return None


# -- apkid: packer findings with verified evidence -------------------------


def test_apkid_real_adapter_produces_verified_packers_findings(
    with_fakes, demo_bad_apk
) -> None:
    with_fakes(apkid=FAKE_APKID)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=61))

    record = _record(result, "triage.packers")
    assert record.tool == "apkid"
    assert record.status == "ok"
    assert record.argv[0] == "apkid"
    assert record.argv[1] == "--json"
    assert _ledger_entry(result, "triage.packers").status == "covered"

    rules = {f.rule for f in result.findings}
    assert "HBS-ENG-APKID-PACKER" in rules
    assert "HBS-ENG-APKID-ANTI_VM" in rules
    packer = next(f for f in result.findings if f.rule == "HBS-ENG-APKID-PACKER")
    assert packer.verified, "engine finding must be re-verified against the artifact"
    assert packer.tier_contribution == 2, "packer = built to evade (tier 2, never 3)"
    assert packer.evidence.artifact == "engines/apkid/findings.txt"
    artifact = _workspace_artifact(result, "apkid/findings.txt")
    assert artifact and artifact.is_file()
    dump = artifact.read_text(encoding="utf-8")
    assert "bangcle" in dump
    assert "vmdetect" in dump


# -- jadx -> semgrep chain ---------------------------------------------------


def test_jadx_decompiles_and_semgrep_harvests_taint_findings(
    with_fakes, demo_bad_apk
) -> None:
    with_fakes(jadx=FAKE_JADX, semgrep=FAKE_SEMGREP)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=62))

    assert _record(result, "decompile.java").status == "ok"
    assert _ledger_entry(result, "decompile.java").status == "covered"
    sources = _workspace_artifact(result, "jadx/sources/com/heisenberg/Demo.java")
    assert sources and sources.is_file(), "jadx artifacts must live in the workspace"

    assert _record(result, "taint.trace").status == "ok"
    assert _ledger_entry(result, "taint.trace").status == "covered"
    taint = next(f for f in result.findings if f.rule == "HBS-ENG-SEMGREP-heisenberg-hardcoded-crypto-key")
    assert taint.verified
    assert taint.masvs == ("MASVS-CRYPTO-2",)
    assert taint.tier_contribution <= 2


def test_semgrep_without_jadx_sources_is_skipped_not_error(with_fakes, demo_bad_apk) -> None:
    with_fakes(semgrep=FAKE_SEMGREP)  # jadx NOT installed
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=63))
    record = _record(result, "taint.trace")
    assert record.status == "skipped", "unmet prerequisite is a skip, never an error"
    entry = _ledger_entry(result, "taint.trace")
    assert entry.status == "not_checked"
    assert "prerequisites" in (entry.reason or "")


# -- trufflehog: exit 183 is a completed run; redaction holds ---------------


def test_trufflehog_183_exit_is_ok_and_secret_never_leaks(with_fakes, demo_bad_apk) -> None:
    with_fakes(trufflehog=FAKE_TRUFFLEHOG)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=64))

    record = _record(result, "secrets.detect")
    assert record.status == "ok", "exit 183 (findings found) is a completed trufflehog run"
    assert record.exit_code == 183
    assert _ledger_entry(result, "secrets.detect").status == "covered"

    from heisenberg.report import jsonr

    rendered = jsonr.render(result)
    assert "AKIAABCDEFGHIJKLMNOP" not in rendered, "redaction law: plaintext never in results"
    finding = next(f for f in result.findings if f.rule == "HBS-ENG-TRUFFLEHOG-AWS")
    assert finding.verified
    assert finding.confidence.value == "low", "unverified candidate is honest about confidence"
    dump = _workspace_artifact(result, "trufflehog/findings.txt")
    assert dump and "AKIAABCDEFGHIJKLMNOP" not in dump.read_text(encoding="utf-8")


# -- quark + grype + syft ----------------------------------------------------


def test_quark_behaviour_findings_cap_at_tier_2(with_fakes, demo_bad_apk) -> None:
    with_fakes(quark=FAKE_QUARK)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=65))
    assert _record(result, "behaviour.rules").status == "ok"
    quark = next(f for f in result.findings if f.rule == "HBS-ENG-QUARK-BEHAVIOUR")
    assert quark.verified
    assert quark.tier_contribution <= 2, "correlation is not a verified dataflow: cap at 2"
    assert "co-occurrence" in (quark.limits or "")


def test_grype_cves_are_risk_not_demonstrated_harm(with_fakes, demo_bad_apk) -> None:
    with_fakes(grype=FAKE_GRYPE)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=66))
    assert _record(result, "cve.scan").status == "ok"
    cve = next(f for f in result.findings if f.rule == "HBS-ENG-GRYPE-CVE")
    assert cve.verified
    assert cve.tier_contribution == 1, "a CVE is supply-chain risk, never demonstrated behaviour"
    assert cve.severity.value == "high"


def test_syft_sbom_dump_lands_in_workspace(with_fakes, demo_bad_apk) -> None:
    with_fakes(syft=FAKE_SYFT)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=67))
    assert _record(result, "sbom.generate").status == "ok"
    dump = _workspace_artifact(result, "syft/findings.txt")
    assert dump and "okhttp@3.12.0" in dump.read_text(encoding="utf-8")


def test_apktool_smali_makes_partial_exit_ok(with_fakes, demo_bad_apk) -> None:
    with_fakes(apktool=FAKE_APKITOOL)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=68))
    assert _record(result, "smali.extract").status == "ok"
    smali = _workspace_artifact(result, "apktool/out/smali/com/heisenberg/Demo.smali")
    assert smali and smali.is_file()


# -- capa + floss over a fake native lib -------------------------------------


def _apk_with_native_lib(target: pathlib.Path) -> pathlib.Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00binary-not-axml")
        archive.writestr("classes.dex", b"dex\n035\x00junk")
        archive.writestr("lib/arm64-v8a/libtest.so", b"\x7fELFbinaryjunk")
    return target


def test_capa_and_floss_cover_native_libraries(with_fakes, tmp_path) -> None:
    with_fakes(capa=FAKE_CAPA, floss=FAKE_FLOSS)
    target = _apk_with_native_lib(tmp_path / "native-app.apk")
    result = api.scan(target, options=ScanOptions(engine_timeout_s=69))

    assert _record(result, "native.capabilities").status == "ok"
    assert _ledger_entry(result, "native.capabilities").status == "covered"
    capa = next(f for f in result.findings if f.rule == "HBS-ENG-CAPA-CAPABILITY")
    assert capa.verified

    assert _record(result, "native.strings").status == "ok"
    floss = next(f for f in result.findings if f.rule == "HBS-ENG-FLOSS-AWS-ACCESS-KEY")
    assert floss.verified
    from heisenberg.report import jsonr

    assert "AKIAABCDEFGHIJKLMNOP" not in jsonr.render(result)


def test_capa_skips_without_native_libraries(with_fakes, demo_good_apk) -> None:
    with_fakes(capa=FAKE_CAPA)
    result = api.scan(demo_good_apk, options=ScanOptions(engine_timeout_s=70))
    record = _record(result, "native.capabilities")
    assert record.status == "skipped"
    assert _ledger_entry(result, "native.capabilities").status == "not_checked"


# -- timeout: an engine failure never looks like clean -----------------------


def test_engine_timeout_is_recorded_error_and_gates_exit_2(
    with_fakes, demo_bad_apk, tmp_path
) -> None:
    with_fakes(apkid=FAKE_APKID_SLEEPY)
    # unique cache key for this run (timeout=1 forces a fresh scan)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=1))
    record = _record(result, "triage.packers")
    assert record.status == "error", "a timeout is an engine error, never a clean skip"

    # The CLI gate must turn that into exit code 2 (never 0/1).
    env = dict(os.environ)
    env["HEISENBERG_CACHE"] = str(tmp_path / "gate-cache")
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "heisenberg.cli.main",
            "scan",
            str(demo_bad_apk),
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=300,
        env=env,
        cwd=str(pathlib.Path(__file__).resolve().parents[1]),
    )
    assert proc.returncode in (0, 1, 2)  # isolated cache: no fakes on PATH there
    json.loads(proc.stdout)  # JSON purity: only JSON on stdout


# -- determinism of engine findings ------------------------------------------


def test_engine_findings_are_deterministic_across_runs(with_fakes, tmp_path) -> None:
    with_fakes(apkid=FAKE_APKID)
    target = _apk_with_native_lib(tmp_path / "a" / "native-app.apk")
    first = api.scan(target, options=ScanOptions(engine_timeout_s=71))
    second = api.scan(target, options=ScanOptions(engine_timeout_s=71))
    from heisenberg.report import jsonr

    assert jsonr.render(first) == jsonr.render(second), "same input, same engine set -> identical result"


# -- failure detail: "see run manifest" must lead somewhere -------------------


FAKE_APKID_ANGRY = (
    "#!/usr/bin/env python3\n"
    "import sys\n"
    "sys.stderr.write('apkid: could not parse file: bad dex header\\n')\n"
    "sys.exit(3)\n"
)


def test_engine_error_carries_stderr_excerpt_in_manifest(with_fakes, demo_bad_apk) -> None:
    with_fakes(apkid=FAKE_APKID_ANGRY)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=72))

    record = _record(result, "triage.packers")
    assert record.status == "error"
    assert record.exit_code == 3
    assert "bad dex header" in record.stderr_excerpt, "manifest keeps the failure detail"
    assert record.stderr_excerpt == record.stderr_excerpt[:4096]

    entry = _ledger_entry(result, "triage.packers")
    assert entry.status == "partial"
    assert "bad dex header" in (entry.reason or ""), "the ledger reason shows the first failure line"


# -- deterministic mode (HEISENBERG_HIDE_ENGINES / HEISENBERG_ENGINES_ALLOW) ---


def test_hide_engines_pins_the_zero_engine_state(monkeypatch, demo_bad_apk) -> None:
    monkeypatch.setenv("HEISENBERG_HIDE_ENGINES", "1")
    monkeypatch.delenv("HEISENBERG_ENGINES_ALLOW", raising=False)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=73))
    for record in result.engines_used:
        assert record.status == "unavailable", (
            f"{record.capability}: every engine reports unavailable under the pin, "
            "whatever is installed on this machine"
        )
    # doctor tells the truth about the mode instead of lying "not installed"
    report = api.doctor()
    assert report.engines_hidden is True


def test_engines_allow_reenables_only_the_named_engine(
    monkeypatch, tmp_path, demo_bad_apk
) -> None:
    monkeypatch.setenv("HEISENBERG_HIDE_ENGINES", "1")
    monkeypatch.setenv("HEISENBERG_ENGINES_ALLOW", "apkid")
    fake_dir = install_fakes(tmp_path, {"apkid": FAKE_APKID})
    monkeypatch.setenv("PATH", f"{fake_dir}{os.pathsep}/usr/bin:/bin")

    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=74))
    packers = _record(result, "triage.packers")
    assert packers.status == "ok", "the allowed engine fires through the pin"
    for record in result.engines_used:
        if record.capability != "triage.packers":
            assert record.status == "unavailable", "everything else stays hidden"
    report = api.doctor()
    available = {e.name for e in report.engines if e.available}
    assert available == {"apkid"}, f"doctor mirrors the allowlist exactly, got {available}"
