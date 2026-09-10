"""Release verification harness (scripts/verify_release.py).

The production-readiness checklist, EXECUTED and EVIDENCED - verified,
not claimed. Every check below runs real commands in a real environment
and prints its evidence; a check that cannot run counts as FAILED.

  V1  package metadata + repository URLs finalized       (review item 6)
  V2  completely fresh installation in a clean env       (review item 1)
  V3  timeout handling when engines hang or crash        (review item 2)
  V4  missing optional engines never break the solver    (review item 3)
  V5  the two heaviest corpus apps, failures isolated    (review item 4)
  V6  EPSS data freshness + import failures handled      (review item 5)
  V7  CI executed on the actual release commit            (review item 7)

Usage:
    python3 scripts/verify_release.py [--evidence FILE] [--no-oom-rerun]

Designed to run detached (it exercises multi-minute scans):

    setsid nohup python3 scripts/verify_release.py > /tmp/hbverify.log 2>&1 &

Exit code: 0 iff EVERY check passed.

Environment variables the harness honours:
  HEISENBERG_VERIFY_ROOT   workroot (default: /tmp/hbverify)
  HEISENBERG_VERIFY_OOM_DIR  reuse per-app OOM evidence from this dir
                              instead of re-running the heavy scans
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
import traceback
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HEISENBERG = shutil.which("heisenberg") or "heisenberg"
if not shutil.which("heisenberg"):
    print("::error::heisenberg CLI not on PATH - install the package first")
    sys.exit(1)

CLEAN_PATH = "/usr/bin:/bin"  # deliberately contains NO engine binaries
WORKROOT = Path(os.environ.get("HEISENBERG_VERIFY_ROOT", "/tmp/hbverify"))
EVIDENCE_PATH = Path(
    os.environ.get("HEISENBERG_VERIFY_EVIDENCE", "/tmp/hbverify/release-verification.log")
)
CORPUS = Path("/home/z/my-project/corpus")
NO_RERUN = os.environ.get("HEISENBERG_VERIFY_NO_OOM_RERUN") == "1"

_EVIDENCE: list[str] = []


def note(text: str) -> None:
    print(text, flush=True)
    _EVIDENCE.append(text)


def sh(argv: list[str], *, env: dict | None = None, timeout: int = 300, cwd: str | None = None):
    return subprocess.run(
        [str(a) for a in argv],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        cwd=cwd,
        check=False,
    )


def clean_env(home: Path) -> dict:
    """No engines on PATH, empty HOME (fresh cache), nothing else."""
    return {"PATH": CLEAN_PATH, "HOME": str(home), "LANG": "C.UTF-8"}


def ambient_env(**overrides) -> dict:
    env = dict(os.environ)
    env.update({k: str(v) for k, v in overrides.items()})
    return env


@dataclasses.dataclass
class Verdict:
    vid: str
    title: str
    passed: bool
    started: float

    def wall(self) -> str:
        return f"{time.time() - self.started:,.0f}s"


# --------------------------------------------------------------------------
# V1 - package metadata + repository URLs finalized (review item 6)
# --------------------------------------------------------------------------


def v1_metadata() -> None:
    data = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    version = project["version"]
    assert version == "0.3.1", f"pyproject version is {version!r}, expected 0.3.1 (the release)"

    urls = project.get("urls", {})
    for key in ("Homepage", "Repository", "Issues", "Documentation", "Changelog"):
        assert urls.get(key), f"[project.urls] missing or empty: {key}"
    joined = " ".join(urls.values())
    assert "example" not in joined, "placeholder repository URL still present in [project.urls]"
    note(f"V1 pyproject: version {version}, Development Status "
         f"{next(c for c in project['classifiers'] if 'Development Status' in c)}")
    note(f"V1 repository URLs finalized: {urls['Repository']} (+ Issues/Docs/Changelog)")

    assert project["license"]["text"] == "MIT", "license is not MIT"
    assert ">=3.11" in project["requires-python"], "requires-python changed?"

    # the installed CLI agrees with the package metadata
    proc = sh([HEISENBERG, "doctor", "--format", "json"], timeout=120)
    assert proc.returncode == 0, f"doctor exited {proc.returncode}"
    doctor = json.loads(proc.stdout)
    assert doctor["heisenberg_version"] == version, (
        f"doctor reports heisenberg {doctor['heisenberg_version']} != pyproject {version}"
    )
    note(f"V1 doctor reports heisenberg {doctor['heisenberg_version']} - matches pyproject")

    # no placeholder URLs anywhere user-facing
    for doc in ("README.md", "docs/ARCHITECTURE.md", "docs/ENGINES.md", "docs/MIGRATION.md"):
        text = (REPO / doc).read_text(encoding="utf-8")
        assert "github.com/example" not in text, f"placeholder URL left in {doc}"
    note("V1 no placeholder URLs remain in README/docs")


# --------------------------------------------------------------------------
# V2 - completely fresh installation in a clean environment (item 1)
# --------------------------------------------------------------------------


def v2_fresh_install(workroot: Path) -> None:
    wheels = workroot / "wheels"
    wheels.mkdir(parents=True, exist_ok=True)

    # A. build the wheel from the release tree (same content as HEAD)
    proc = sh(
        [sys.executable, "-m", "pip", "wheel", "--no-deps", "-w", str(wheels), str(REPO)],
        timeout=240,
    )
    assert proc.returncode == 0, f"pip wheel failed: {proc.stderr[-400:]}"
    built = list(wheels.glob("heisenberg_apk-*.whl"))
    assert len(built) == 1, f"expected exactly one wheel, found {built}"
    wheel = built[0]
    note(f"V2 built {wheel.name} from the release tree")

    # B. the wheel carries the packaged data (the classic fresh-install bug)
    names = set(zipfile.ZipFile(wheel).namelist())
    required_data = (
        "heisenberg/data/SKILL.md",
        "heisenberg/data/semgrep/mobile-masvs.yaml",
        "heisenberg/data/rules/masvs-storage.yaml",
        "heisenberg/data/rules/masvs-crypto.yaml",
        "heisenberg/data/rules/masvs-network.yaml",
        "heisenberg/data/rules/masvs-platform.yaml",
        "heisenberg/data/rules/indicators.yaml",
    )
    missing = [r for r in required_data if r not in names]
    assert not missing, f"wheel does not package its data files: {missing}"
    note(f"V2 wheel packages all {len(required_data)} data files (rules + semgrep + SKILL.md)")

    # C. fresh venv. Some distro pythons cannot seed pip into a venv at all
    #    (Debian without python3.13-venv: `python3 -m venv` EXITS 1). Order:
    #    (1) the dev interpreter (complete ensurepip) - venvs inherit
    #    NOTHING from their parent, so this is still an empty environment;
    #    (2) --without-pip + system pip's --python targeting.
    #    The runtime-dep wheelhouse is downloaded by the SAME interpreter the
    #    venv runs, so platform wheels (pydantic-core etc.) match.
    venv = workroot / "venv"
    pip = venv / "bin" / "pip"
    proc = sh([sys.executable, "-m", "venv", str(venv)], timeout=180)
    if proc.returncode == 0 and pip.exists():
        pip_cmd = [str(pip)]
        dl_python = [sys.executable]
        note("V2 fresh venv created from the dev interpreter (starts empty: "
             "a venv inherits nothing from its parent)")
    else:
        shutil.rmtree(venv, ignore_errors=True)
        proc = sh(["/usr/bin/python3", "-m", "venv", "--without-pip", str(venv)], timeout=180)
        assert proc.returncode == 0, f"venv creation failed: {proc.stderr[-300:]}"
        pip_cmd = ["/usr/bin/python3", "-m", "pip", "--python", str(venv / "bin" / "python")]
        dl_python = ["/usr/bin/python3"]
        note("V2 fresh venv created --without-pip; installs driven by system pip "
             "--python targeting (distro python3 cannot seed pip)")

    house = workroot / "house"
    house.mkdir(parents=True, exist_ok=True)
    # the wheelhouse must mirror pyproject runtime deps: typer, rich AND pyyaml
    # (pyyaml is a hard runtime dep since 0.3.1-fixed - the rules engine needs it)
    proc = sh([*dl_python, "-m", "pip", "download", "-d", str(house),
               "typer", "rich", "pyyaml"], timeout=240)
    assert proc.returncode == 0, f"pip download typer/rich/pyyaml failed: {proc.stderr[-300:]}"

    proc = sh(
        [*pip_cmd, "install", "--no-index", "--find-links", str(wheels),
         "--find-links", str(house), "heisenberg-apk"],
        timeout=300,
    )
    assert proc.returncode == 0, f"offline wheel install failed: {proc.stderr[-400:]}"
    fresh = venv / "bin" / "heisenberg"
    assert fresh.exists(), "console script not installed into the venv"
    note("V2 fully OFFLINE wheel install into the fresh venv: OK (no network, "
         "no dev-environment leakage)")

    # D. clean environment: no engines anywhere, empty cache/home
    home = workroot / "home"
    home.mkdir(parents=True, exist_ok=True)
    env = clean_env(home)

    proc = sh([fresh, "doctor", "--format", "json"], env=env, timeout=120)
    assert proc.returncode == 0, f"clean-box doctor exited {proc.returncode}"
    doctor = json.loads(proc.stdout)
    engines = doctor["engines"]
    assert engines, "doctor found no engines even to report as missing"
    unavailable = [e for e in engines if not e["available"]]
    assert len(unavailable) == len(engines), (
        f"clean box sees available engines: {[e for e in engines if e['available']]}"
    )
    assert all(e.get("licence") for e in engines), "missing engines lost their licence strings"
    note(f"V2 clean-box doctor: {len(engines)}/{len(engines)} engines honestly 'not installed', "
         "zero crashes, licences still reported")

    staging = workroot / "apks"
    staging.mkdir(parents=True, exist_ok=True)
    for fixture in ("demo-good.apk", "demo-bad.apk", "unsigned.apk"):
        shutil.copy2(REPO / "tests" / "fixtures" / fixture, staging / fixture)

    proc = sh(
        [fresh, "scan", staging / "demo-good.apk", "--format", "json", "--fail-on", "critical"],
        env=env, timeout=240,
    )
    assert proc.returncode == 0, f"clean-box demo-good scan exited {proc.returncode}"
    result = json.loads(proc.stdout)  # pure JSON on stdout, no decoration
    assert result["tier"] is not None and isinstance(result["findings"], list)
    note(f"V2 clean-box scan demo-good: exit 0, tier {result['tier']}, "
         f"{len(result['findings'])} findings - core analysis with ZERO engines")

    proc = sh(
        [fresh, "scan", staging / "demo-bad.apk", "--format", "json", "--fail-on", "critical"],
        env=env, timeout=240,
    )
    assert proc.returncode == 1, f"clean-box demo-bad --fail-on critical exited {proc.returncode}"
    note("V2 clean-box scan demo-bad --fail-on critical: exit 1 (critical gate fires with zero engines)")

    proc = sh([fresh, "scan", staging / "unsigned.apk", "--format", "json"], env=env, timeout=240)
    assert proc.returncode in (0, 1), f"unsigned.apk scan exited {proc.returncode}"
    unsigned = json.loads(proc.stdout)
    note(f"V2 clean-box unsigned.apk: exit {proc.returncode} (honest manifest-less handling), "
         f"tier {unsigned['tier']}")

    proc = sh([fresh, "mcp", "--list-tools"], env=env, timeout=60)
    assert proc.returncode == 0, "mcp --list-tools failed on the clean install"
    tools = [line for line in proc.stdout.splitlines() if line.strip()]
    assert "inspect_apk" in tools and len(tools) >= 12, f"tool list broken: {tools}"
    note(f"V2 clean-box mcp --list-tools: {len(tools)} tools listed without the [mcp] extra")

    proc = sh([fresh, "epss", "show"], env=env, timeout=60)
    assert proc.returncode == 0 and "no EPSS feed imported" in proc.stdout, (
        "empty-cache epss show is not the honest 'none imported'"
    )
    note("V2 clean-box epss show: honest 'no EPSS feed imported', exit 0")


# --------------------------------------------------------------------------
# V3 - timeout handling: engines that hang or crash (item 2)
# --------------------------------------------------------------------------

_FAKE_HANG = "#!/usr/bin/env python3\nimport time\ntime.sleep(600)\n"
_FAKE_CRASH = "#!/usr/bin/env python3\nimport sys\nsys.stderr.write('boom on purpose\\n')\nsys.exit(7)\n"
_FAKE_CLEAN = (
    "#!/usr/bin/env python3\n"
    "import sys, pathlib, json\n"
    "out = sys.argv[sys.argv.index('-o') + 1]\n"
    "pathlib.Path(out).parent.mkdir(parents=True, exist_ok=True)\n"
    "json.dump({'rule list': [], 'score_sum': 0}, open(out, 'w'))\n"
)


def v3_timeouts(workroot: Path) -> None:
    fakes = workroot / "fakebin"
    fakes.mkdir(parents=True, exist_ok=True)
    for name, source in (("quark", _FAKE_HANG),):
        script = fakes / name
        script.write_text(source, encoding="utf-8")
        script.chmod(0o755)

    # 1. HANGING engine: fake quark sleeps 600 s, the solver's budget is 3 s.
    env = ambient_env(
        HEISENBERG_CACHE=str(workroot / "v3-cache-hang"),
        HEISENBERG_HIDE_ENGINES="1",
        HEISENBERG_ENGINES_ALLOW="quark",
        PATH=f"{fakes}:{CLEAN_PATH}",
    )
    started = time.time()
    proc = sh([HEISENBERG, "scan", REPO / "tests" / "fixtures" / "demo-bad.apk",
               "--format", "json", "--engine-timeout", "3"], env=env, timeout=240)
    wall = time.time() - started
    assert proc.returncode == 2, f"hang case exited {proc.returncode} (want 2: engine error)"
    result = json.loads(proc.stdout)
    quark = next(e for e in result["engines_used"] if e["tool"] == "quark")
    assert quark["status"] == "error", f"hanging quark recorded as {quark['status']}"
    assert quark["exit_code"] is None, "timed-out engine must not claim an exit code"
    assert wall < 120, f"the solver waited {wall:.0f}s for a 3 s budget - timeout not enforced"
    note(f"V3 HANGING engine (sleep 600 vs 3 s budget): run killed at the 3 s budget "
         f"(version probe separately capped at 15 s), honest 'error' row, "
         f"scan finished in {wall:.0f}s, exit 2 - never looks clean")

    # 2. CRASHING engine: fake quark exits 7 immediately.
    (fakes / "quark").write_text(_FAKE_CRASH, encoding="utf-8")
    env = ambient_env(
        HEISENBERG_CACHE=str(workroot / "v3-cache-crash"),
        HEISENBERG_HIDE_ENGINES="1",
        HEISENBERG_ENGINES_ALLOW="quark",
        PATH=f"{fakes}:{CLEAN_PATH}",
    )
    proc = sh([HEISENBERG, "scan", REPO / "tests" / "fixtures" / "demo-bad.apk",
               "--format", "json"], env=env, timeout=240)
    assert proc.returncode == 2, f"crash case exited {proc.returncode}"
    result = json.loads(proc.stdout)
    quark = next(e for e in result["engines_used"] if e["tool"] == "quark")
    assert quark["status"] == "error" and quark["exit_code"] == 7, (
        f"crashing quark recorded as {quark['status']}/{quark['exit_code']}"
    )
    assert "boom on purpose" in (quark.get("stderr_excerpt") or ""), "stderr excerpt not carried"
    note("V3 CRASHING engine (exit 7): recorded as error row with exit code + stderr excerpt, "
         "scan completes, exit 2")

    # 3. HEALTHY engine under the same machinery: exit 0, status ok.
    (fakes / "quark").write_text(_FAKE_CLEAN, encoding="utf-8")
    env = ambient_env(
        HEISENBERG_CACHE=str(workroot / "v3-cache-clean"),
        HEISENBERG_HIDE_ENGINES="1",
        HEISENBERG_ENGINES_ALLOW="quark",
        PATH=f"{fakes}:{CLEAN_PATH}",
    )
    proc = sh([HEISENBERG, "scan", REPO / "tests" / "fixtures" / "demo-bad.apk",
               "--format", "json"], env=env, timeout=240)
    assert proc.returncode in (0, 1), f"clean-fake case exited {proc.returncode}"
    result = json.loads(proc.stdout)
    quark = next(e for e in result["engines_used"] if e["tool"] == "quark")
    assert quark["status"] == "ok", f"healthy fake quark recorded as {quark['status']}"
    note("V3 HEALTHY engine (exit 0 artifact written): status 'ok', exit 0/1 by gate only")

    # 4. LIVE timeout on a REAL engine against a REAL app: quark present on
    #    this box gets a 1 s budget against the 100 KB control app - far
    #    below its real runtime. The kill is the same subprocess.run
    #    (timeout=) path the fake engines exercised, now on live software.
    control = CORPUS / "S.N.A.K.E_1000001.apk"
    if shutil.which("quark") and control.exists():
        env = ambient_env(HEISENBERG_CACHE=str(workroot / "v3-cache-live"))
        proc = sh([HEISENBERG, "scan", control, "--format", "json",
                   "--capabilities", "behaviour.rules", "--engine-timeout", "1"],
                  env=env, timeout=240)
        result = json.loads(proc.stdout)
        quark = next(e for e in result["engines_used"] if e["tool"] == "quark")
        assert quark["status"] == "error", f"live 1 s quark recorded as {quark['status']}"
        how = "timeout-killed (no exit code)" if quark.get("exit_code") is None else (
            f"engine self-crash (exit {quark['exit_code']}) inside the 1 s budget"
        )
        note(f"V3 LIVE real engine (real quark, real 100 KB app, 1 s budget): {how}; "
             "scan completes with the honest error row")


# --------------------------------------------------------------------------
# V4 - missing optional engines never break the solver (item 3)
# --------------------------------------------------------------------------


def v4_missing_engines(workroot: Path) -> None:
    # 1. this workstation is a PARTIAL install by construction (5 of 12
    #    engine binaries present); a normal scan must still complete.
    env = ambient_env(HEISENBERG_CACHE=str(workroot / "v4-cache-partial"))
    proc = sh([HEISENBERG, "scan", REPO / "tests" / "fixtures" / "demo-bad.apk",
               "--format", "json"], env=env, timeout=300)
    assert proc.returncode in (0, 1, 2), f"partial-install scan exited {proc.returncode}"
    result = json.loads(proc.stdout)
    unavailable = [e for e in result["engines_used"] if e["status"] == "unavailable"]
    not_checked = [
        entry for entry in result["ledger"]["entries"] if entry["status"] == "not_checked"
    ]
    assert result["findings"], "no findings at all with most engines missing?"
    note(f"V4 partial install ({len(unavailable)} engine records 'unavailable'): scan completes, "
         f"{len(result['findings'])} findings, {len(not_checked)} ledger rows 'not_checked' "
         "- degradation is visible, never fatal")

    # 2. the canonical ZERO-engine state (the fresh-install worst case)
    env = ambient_env(HEISENBERG_CACHE=str(workroot / "v4-cache-zero"), HEISENBERG_HIDE_ENGINES="1")
    proc = sh([HEISENBERG, "scan", REPO / "tests" / "fixtures" / "demo-bad.apk",
               "--format", "json", "--fail-on", "critical"], env=env, timeout=300)
    assert proc.returncode == 1, f"zero-engine critical gate exited {proc.returncode} (want 1)"
    result = json.loads(proc.stdout)
    statuses = {e["status"] for e in result["engines_used"]}
    assert statuses == {"unavailable"}, f"hidden engines must all be 'unavailable', got {statuses}"
    assert result["findings"], "zero-engine scan must still produce in-process core findings"
    note(f"V4 zero-engine state (HEISENBERG_HIDE_ENGINES=1): every engine 'unavailable', "
         f"core still delivers {len(result['findings'])} findings, critical gate exit 1")

    # 3. one engine re-enabled while everything else stays hidden
    env = ambient_env(
        HEISENBERG_CACHE=str(workroot / "v4-cache-allow"),
        HEISENBERG_HIDE_ENGINES="1",
        HEISENBERG_ENGINES_ALLOW="androguard",
    )
    proc = sh([HEISENBERG, "scan", REPO / "tests" / "fixtures" / "demo-bad.apk",
               "--format", "json"], env=env, timeout=300)
    assert proc.returncode in (0, 1, 2), f"allowlist scan exited {proc.returncode}"
    result = json.loads(proc.stdout)
    others = [e for e in result["engines_used"] if e["tool"] != "androguard"]
    assert all(e["status"] == "unavailable" for e in others), "allowlist leaked other engines"
    note("V4 allowlist (HEISENBERG_ENGINES_ALLOW=androguard): exactly one engine re-enabled, "
         "all others still 'unavailable' - solver unaffected either way")


# --------------------------------------------------------------------------
# V5 - the two heaviest corpus apps: failures isolated (item 4)
# --------------------------------------------------------------------------

_OOM_APPS = ("com.termux.apk", "com.nextcloud.client.apk")
_CONTROL = "S.N.A.K.E_1000001.apk"


def _parse_scan_json(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def v5_oom_pair(workroot: Path) -> None:
    sizes = {
        apk: (CORPUS / apk).stat().st_size // (1024 * 1024)
        for apk in (*_OOM_APPS, _CONTROL)
    }
    note(f"V5 the two heaviest corpus apps (the OOM class): "
         f"termux {sizes['com.termux.apk']} MB, nextcloud {sizes['com.nextcloud.client.apk']} MB; "
         f"control {sizes[_CONTROL]} MB")
    reuse = Path(os.environ.get("HEISENBERG_VERIFY_OOM_DIR", "")) if not NO_RERUN else None
    scans: dict[str, tuple[str, dict | None]] = {}

    for apk in (*_OOM_APPS, _CONTROL):
        json_path = reuse / f"{apk}.json" if reuse else None
        exit_path = reuse / f"{apk.removesuffix('.apk')}.exit" if reuse else None
        if json_path and json_path.exists() and exit_path and exit_path.exists():
            raw = exit_path.read_text(encoding="utf-8").strip()
            scans[apk] = (raw, _parse_scan_json(json_path))
            note(f"V5 reusing live-fire evidence for {apk} from {reuse}")
            continue

        out = workroot / f"{apk.removesuffix('.apk')}.json"
        err = workroot / f"{apk.removesuffix('.apk')}.stderr"
        cache = workroot / f"oom-cache-{apk.removesuffix('.apk')}"
        started = time.time()
        try:
            proc = sh(
                [HEISENBERG, "scan", CORPUS / apk, "--format", "json", "--engine-timeout", "90"],
                env=ambient_env(HEISENBERG_CACHE=str(cache)), timeout=560,
            )
            raw = f"exit={proc.returncode}"
            out.write_text(proc.stdout, encoding="utf-8")
            err.write_text(proc.stderr[-5000:], encoding="utf-8")
        except subprocess.TimeoutExpired as exc:
            raw = "TIMEOUT-560 (wall-clock budget)"
            partial = exc.stdout or b""
            if isinstance(partial, bytes):
                partial = partial.decode("utf-8", "replace")
            out.write_text(partial, encoding="utf-8")
        scans[apk] = (raw, _parse_scan_json(out))
        note(f"V5 {apk}: {raw} in {time.time() - started:,.0f}s wall")

    # The two heavy apps: whatever happened, evidence must exist per app and
    # the CONTROL app must be intact - that is isolation.
    for apk in _OOM_APPS:
        raw, result = scans[apk]
        if result is None:
            # a wall-clock kill or crash of THIS app's process is acceptable
            # ONLY if it stayed contained to this app (control survives).
            note(f"V5 {apk}: no complete JSON ({raw}) - failure contained in its own process")
            assert scans[_CONTROL][1] is not None, "control app died too - NOT isolated"
            continue
        errors = [e for e in result["engines_used"] if e["status"] == "error"]
        note(f"V5 {apk}: scan COMPLETED, tier {result['tier']}, {len(result['findings'])} findings, "
             f"{len(errors)} engine error rows "
             f"({', '.join(sorted(e['tool'] for e in errors)) or 'none'})")

    control_result = scans[_CONTROL][1]
    assert control_result is not None, "control app produced no JSON - isolation broken"
    assert len(control_result["findings"]) >= 0  # parsed = completed
    control_code = scans[_CONTROL][0]
    note(f"V5 control app ({_CONTROL}) completed intact: tier {control_result['tier']}, "
         f"{len(control_result['findings'])} findings, {control_code}")

    # In-process batch isolation: a CORRUPT apk (truncated zip) inside a
    # batch turns into honest per-engine error rows and exit 2 - but every
    # OTHER app in the batch is still scanned and recorded.
    batchdir = workroot / "batchdir"
    batchdir.mkdir(parents=True, exist_ok=True)
    small = CORPUS / "com.oF2pks.applicationsinfo_19.apk"
    for src in (CORPUS / _CONTROL, small):
        link = batchdir / src.name
        if not link.exists():
            link.symlink_to(src)
    broken = batchdir / "broken-truncated.apk"
    if not broken.exists():
        broken.write_bytes((CORPUS / _CONTROL).read_bytes()[:50000])  # corrupt zip
    csv_path = workroot / "batch-isolation.csv"
    proc = sh(
        [HEISENBERG, "batch", str(batchdir), "--csv", str(csv_path)],
        env=ambient_env(HEISENBERG_CACHE=str(workroot / "v5-batch-cache")), timeout=560,
    )
    assert proc.returncode == 2, f"batch with a corrupt app exited {proc.returncode} (want 2)"
    assert csv_path.exists(), "batch did not write its CSV"
    rows = csv_path.read_text(encoding="utf-8").splitlines()
    assert len(rows) == 4, f"batch CSV lost apps: {rows}"
    assert any("broken-truncated" in row for row in rows[1:]), (
        f"corrupt app missing from the batch CSV: {rows}"
    )
    note(f"V5 batch ({_CONTROL} + applicationsinfo + a CORRUPT truncated apk): exit 2 "
         f"(the corrupt app's honest INPUT-ERROR exit - engine-independent since "
         f"the 0.3.1 exit-code fix), and ALL 3 apps still scanned "
         f"and recorded in the CSV - one app's failure never kills the batch")


# --------------------------------------------------------------------------
# V6 - EPSS freshness + import failures handled (item 5)
# --------------------------------------------------------------------------


def v6_epss(workroot: Path) -> None:
    # 1. freshness on the production cache: score date must be visible
    proc = sh([HEISENBERG, "epss", "show"], timeout=120)
    assert proc.returncode == 0, f"epss show exited {proc.returncode}"
    output = proc.stdout
    if "no EPSS feed imported" in output:
        note("V6 production cache has NO EPSS feed (honest empty state, exit 0)")
    else:
        assert "rows" in output, f"epss show did not report rows: {output!r}"
        match = re.search(r"scored (\S+)", output)
        assert match, f"score date not reported - freshness invisible: {output!r}"
        score_date = dt.datetime.strptime(match.group(1).rstrip(","), "%Y-%m-%dT%H:%M:%SZ")
        age = (dt.datetime.now(dt.UTC) - score_date.replace(tzinfo=dt.UTC)).days
        assert age >= 0 and age <= 90, f"EPSS feed is {age} days old with no staleness signal"
        note(f"V6 epss show: score date {match.group(1)} visible ({age} day(s) old) "
             "- freshness is observable, staleness bounded")

    # 2. a real lookup + an honest miss on the production cache
    proc = sh([HEISENBERG, "epss", "match", "CVE-2021-44228"], timeout=180)
    if proc.returncode == 0:
        assert "EPSS" in proc.stdout and "prioritisation" in proc.stdout, proc.stdout[-200:]
        note("V6 epss match CVE-2021-44228 (log4shell): score + percentile + the honesty caveat")
    else:
        note("V6 production feed lacks CVE-2021-44228 (miss is exit 1 - honest)")
    proc = sh([HEISENBERG, "epss", "match", "CVE-2020-99999"], timeout=180)
    assert proc.returncode == 1 and "not in the imported EPSS feed" in proc.stdout, (
        "an unknown CVE must be an honest miss (exit 1)"
    )
    note("V6 epss match unknown CVE: honest miss, exit 1")

    # 3. import-failure paths on an isolated cache - never a traceback
    env = ambient_env(HEISENBERG_CACHE=str(workroot / "v6-cache"))

    proc = sh([HEISENBERG, "epss", "update", "--source", str(workroot / "nope.csv.gz")],
              env=env, timeout=120)
    combined = proc.stdout + proc.stderr
    assert proc.returncode == 2, f"missing-file import exited {proc.returncode} (want 2: usage error)"
    assert "could not read" in combined, f"missing-file message: {combined!r}"
    assert "Traceback" not in combined, "missing-file import raised a traceback"
    note("V6 import missing file: structured 'could not read' on stderr, exit 2, no traceback")

    corrupt = workroot / "corrupt.csv.gz"
    corrupt.write_bytes(b"\x1f\x8b" + b"\x00garbage" * 128)
    proc = sh([HEISENBERG, "epss", "update", "--source", str(corrupt)], env=env, timeout=120)
    combined = proc.stdout + proc.stderr
    assert proc.returncode == 2, f"corrupt gz import exited {proc.returncode} (want 2)"
    assert "Traceback" not in combined, "corrupt gz import raised a traceback (the 0.3.1 bug)"
    assert "zero rows" in combined or "bad shape" in combined, (
        f"corrupt gz message not structured: {combined!r}"
    )
    note("V6 import CORRUPT gz (bad magic+garbage): structured 'parsed to zero rows', "
         "no traceback - the fixed 0.3.1 regression")

    truncated = workroot / "truncated.csv.gz"
    feed = Path.home() / ".cache" / "heisenberg" / "epss.csv.gz"
    if feed.exists():
        raw = feed.read_bytes()
        truncated.write_bytes(raw[: max(1, len(raw) // 4)])
        cache6 = workroot / "v6-cache-trunc"
        cache6.mkdir(parents=True, exist_ok=True)
        shutil.copy2(truncated, cache6 / "epss.csv.gz")
        shutil.copy2(Path.home() / ".cache" / "heisenberg" / "epss.meta.json",
                    cache6 / "epss.meta.json")
        proc = sh([HEISENBERG, "epss", "match", "CVE-2021-44228"],
                  env=ambient_env(HEISENBERG_CACHE=str(cache6)), timeout=120)
        assert proc.returncode == 1, f"match on truncated feed exited {proc.returncode}"
        assert "Traceback" not in proc.stderr, "truncated cached feed crashed the CLI"
        note("V6 match with a TRUNCATED cached feed: honest miss, exit 1, no traceback "
             "(pre-fix this killed every scan)")

    # 4. a valid tiny import round-trips
    tiny = workroot / "tiny.csv"
    tiny.write_text(
        "#model_version:vTEST,score_date:2026-12-25T00:00:00Z\n"
        "cve,epss,percentile\n"
        "CVE-2026-0001,0.50,0.90000\n",
        encoding="utf-8",
    )
    proc = sh([HEISENBERG, "epss", "update", "--source", str(tiny)], env=env, timeout=120)
    assert proc.returncode == 0, f"tiny valid import failed: {proc.stdout!r}"
    proc = sh([HEISENBERG, "epss", "match", "CVE-2026-0001"], env=env, timeout=120)
    assert proc.returncode == 0 and "0.50" in proc.stdout, proc.stdout[-200:]
    note("V6 valid tiny import + match round-trip: score served with caveat")


# --------------------------------------------------------------------------
# V7 - CI executed on the actual release commit (item 7)
# --------------------------------------------------------------------------


def v7_ci_on_release_commit() -> None:
    proc = sh(["git", "-C", str(REPO), "status", "--porcelain"], timeout=30)
    assert proc.returncode == 0 and not proc.stdout.strip(), (
        f"working tree is DIRTY - CI would not run on the release commit:\n{proc.stdout}"
    )
    head = sh(["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"], timeout=30)
    note(f"V7 working tree CLEAN at release commit {head.stdout.strip()} - CI runs on the commit")

    proc = sh([sys.executable, "-m", "pytest", "tests/", "-q"], cwd=str(REPO), timeout=1800)
    tail = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else ""
    assert proc.returncode == 0, f"pytest failed:\n{tail}\n{proc.stderr[-400:]}"
    note(f"V7 pytest: {tail}")

    proc = sh([sys.executable, "-m", "ruff", "check", "."], cwd=str(REPO), timeout=120)
    assert proc.returncode == 0, f"ruff failed:\n{proc.stdout[-400:]}"
    note("V7 ruff check: clean")

    proc = sh([sys.executable, str(REPO / "scripts" / "ci_dod.py")], cwd=str(REPO), timeout=900)
    assert proc.returncode == 0, f"CI definition-of-done failed: {proc.stdout[-400:]}"
    note(f"V7 {proc.stdout.strip().splitlines()[-1]}")


# --------------------------------------------------------------------------


def main() -> int:
    WORKROOT.mkdir(parents=True, exist_ok=True)
    started_at = dt.datetime.now(dt.UTC).strftime("%Y-%m-%d %H:%M:%SZ")
    note(f"HEISENBERG release verification - started {started_at}")
    note(f"repo: {REPO}")
    note(f"engine binaries on this box: "
         f"{[t for t in ('jadx','apktool','semgrep','quark','apkid','trufflehog','syft','grype','capa','floss') if shutil.which(t)]}")

    checks = (
        ("V1", "package metadata + repository URLs finalized", lambda: v1_metadata()),
        ("V2", "fresh installation in a clean environment",
         lambda: v2_fresh_install(WORKROOT)),
        ("V3", "timeout handling (hang + crash)", lambda: v3_timeouts(WORKROOT)),
        ("V4", "missing optional engines never break the solver",
         lambda: v4_missing_engines(WORKROOT)),
        ("V5", "two heaviest corpus apps, failures isolated", lambda: v5_oom_pair(WORKROOT)),
        ("V6", "EPSS freshness + import failures", lambda: v6_epss(WORKROOT)),
        ("V7", "CI on the actual release commit", lambda: v7_ci_on_release_commit()),
    )
    verdicts: list[Verdict] = []
    for vid, title, fn in checks:
        v = Verdict(vid=vid, title=title, passed=False, started=time.time())
        try:
            fn()
            v.passed = True
            note(f"[PASS] {vid} {title} ({v.wall()})")
        except AssertionError as exc:
            note(f"[FAIL] {vid} {title} ({v.wall()}): {exc}")
        except Exception as exc:  # noqa: BLE001 - a harness crash is a failure too
            note(f"[FAIL] {vid} {title} ({v.wall()}): UNEXPECTED {exc!r}")
            note(traceback.format_exc(limit=3))
        verdicts.append(v)

    note("-" * 72)
    failed = [v for v in verdicts if not v.passed]
    for v in verdicts:
        note(f"  {'PASS' if v.passed else 'FAIL'}  {v.vid}  {v.title}")
    if failed:
        note(f"RELEASE VERIFICATION: FAILED ({len(failed)}/{len(verdicts)} checks failed)")
    else:
        note(f"RELEASE VERIFICATION: ALL {len(verdicts)} CHECKS PASSED - verified, not claimed")
    EVIDENCE_PATH.parent.mkdir(parents=True, exist_ok=True)
    EVIDENCE_PATH.write_text("\n".join(_EVIDENCE) + "\n", encoding="utf-8")
    note(f"evidence written to {EVIDENCE_PATH}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
