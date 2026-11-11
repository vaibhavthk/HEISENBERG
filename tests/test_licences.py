"""Licence hygiene (tests/test_licences.py).

  * every subprocess engine declares its licence string;
  * GPL/AGPL-only engines are never imported in-process (apkid, quark,
    trufflehog must only ever be invoked as subprocesses);
  * androguard is the single documented library exception, confined to
    engines/androguard_engine.py;
  * `heisenberg doctor` reports every engine with version + licence.
"""

from __future__ import annotations

import ast
import pathlib

from heisenberg import api
from heisenberg.engines import registry

REPO = pathlib.Path(__file__).resolve().parents[1]
PKG = REPO / "heisenberg"

# Libraries that are GPL/AGPL-only and therefore SUBPROCESS-ONLY for an
# MIT project. In-process import of any of these is a licence violation.
GPL_LIBS = {"apkid", "quark", "trufflehog", "semgrep"}


def _imports_of(py: pathlib.Path) -> set[str]:
    tree = ast.parse(py.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_every_engine_declares_licence_and_capability() -> None:
    engines = registry.all_engines()
    assert engines, "the registry must know at least the 11 engine adapters"
    for engine in engines:
        assert engine.name
        assert engine.capability
        assert engine.licence, f"{engine.name}: every engine must declare its licence"
        # licence strings are SPDX-style: at least one '-' or a known token.
        assert any(token in engine.licence for token in ("Apache", "MIT", "GPL", "LGPL", "AGPL")), (
            f"{engine.name}: licence '{engine.licence}' is not a known family"
        )


def test_gpl_engines_are_never_imported_in_process() -> None:
    offenders: list[str] = []
    for py in sorted((PKG / "engines").rglob("*.py")):
        for name in _imports_of(py):
            if name.split(".")[0] in GPL_LIBS:
                offenders.append(f"{py.relative_to(REPO)} imports '{name}' in-process")
    assert not offenders, (
        "GPL/AGPL engines must only be invoked as subprocesses:\n" + "\n".join(offenders)
    )


def test_androguard_exception_confined() -> None:
    offenders: list[str] = []
    for py in sorted(PKG.rglob("*.py")):
        for name in _imports_of(py):
            if name.split(".")[0] != "androguard":
                continue
            if py.name == "androguard_engine.py" and py.parent.name == "engines":
                continue
            offenders.append(f"{py.relative_to(REPO)} imports '{name}'")
    assert not offenders, "androguard may only be imported by its adapter:\n" + "\n".join(offenders)


def test_registry_covers_the_capability_contracts() -> None:
    expected = {
        "java.decompile",
        "smali.extract",
        "packer.identify",
        "manifest.parse",
        "taint.rules",
        "taint.dataflow",
        "behaviour.rules",
        "secrets.detect",
        "sbom.generate",
        "cve.scan",
        "native.capabilities",
        "native.strings",
    }
    assert set(registry.CAPABILITY_CATALOGUE.keys()) == expected
    # java.decompile honours the jadx -> apktool -> androguard order.
    order = [cls.name for cls in registry.CAPABILITY_CATALOGUE["java.decompile"]]
    assert order == ["jadx", "apktool", "androguard"]


def test_doctor_reports_engines_with_licences() -> None:
    report = api.doctor()
    assert report.heisenberg_version
    assert report.engines
    for presence in report.engines:
        assert presence.licence, f"doctor must report licence for {presence.name}"
        assert presence.capability
        # In a bare environment nothing is installed - and doctor survives.
    assert report.mcp_deps_installed in (True, False)
    assert report.cache_dir
