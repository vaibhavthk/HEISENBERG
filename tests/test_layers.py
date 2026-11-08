"""THE LAW TESTS (tests/test_layers.py).

Builds the real import graph with Python's ast module over every .py file
in heisenberg/ and asserts the dependency matrix of docs/ARCHITECTURE.md:

    layer        may import                          never import
    models/      stdlib only                         anything from heisenberg/* (siblings ok)
    engines/     models, stdlib, subprocess          core, api, cli, mcp, report
    core/        models, engines, stdlib              api, cli, mcp, report, typer, rich, fastmcp
    report/      models, stdlib                      core, api, cli, mcp, engines
    api.py       models, core, engines, report       cli, mcp, typer, rich, fastmcp
    cli/         api, models, report, mcp (lazy)    core, engines directly
    mcp/         api, models, report                core, engines, cli

Plus the silence law for core: no print(), no argparse/click/typer/fastmcp/
requests, no sys.exit; and subprocess only ever inside engines/.
"""

from __future__ import annotations

import ast
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
PKG = REPO / "heisenberg"

KNOWN_SUBPKGS = {"api", "models", "engines", "core", "report", "cli", "mcp", "web", "data"}
_LAYERS = {"models", "engines", "core", "report", "cli", "mcp", "web"}

ALLOWED_INTERNAL: dict[str, set[str]] = {
    # __init__.py exports version + api only.
    "root": {"api", "models", "core", "engines", "report"},
    "models": {"models"},
    "engines": {"models", "engines"},
    "core": {"models", "engines", "core"},
    "report": {"models", "report"},
    "api": {"models", "core", "engines", "report"},
    "cli": {"api", "models", "report", "cli", "mcp", "web"},  # mcp/web lazily, for `heisenberg mcp` / `heisenberg web`
    "mcp": {"api", "models", "report", "mcp"},
    "web": {"api", "models", "report", "web"},  # L4c: the third adapter over the facade
}

ALLOWED_EXTERNAL: dict[str, set[str]] = {
    "root": set(),
    "models": set(),  # stdlib only
    # stdlib only (the androguard library exception is confined to
    # engines/androguard_engine.py and asserted separately below).
    "engines": {"androguard"},
    # core/ may lazily import PyYAML (MIT) for rule-spec loading - a pure
    # data-format parser with no network/LLM behaviour, imported only when
    # the rules engine actually runs.
    "core": {"yaml"},
    "report": set(),  # stdlib only
    "api": set(),  # stdlib only
    "cli": {"typer", "rich"},
    "mcp": {"fastmcp", "pydantic"},
    # web/ serves over the stdlib http.server only - zero new dependencies.
    "web": set(),
}

FORBIDDEN_CALLS_IN_CORE = ("print", "exit")  # + argparse/click/typer/fastmcp/requests imports


def module_name(py: pathlib.Path) -> str:
    rel = py.relative_to(PKG.parent)
    parts = list(rel.with_suffix("").parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def file_layer(py: pathlib.Path) -> str:
    mod = module_name(py)
    if mod == "heisenberg":
        return "root"
    sub = mod.split(".")[1]
    if sub == "api":
        return "api"
    if sub in _LAYERS:
        return sub
    return "other"


def imported_layer(name: str) -> str | None:
    """Layer of an import target; None when it is external code."""
    parts = name.split(".")
    if parts[0] != "heisenberg":
        return None
    if len(parts) == 1:
        return "root"
    sub = parts[1]
    if sub == "api":
        return "api"
    if sub in _LAYERS:
        return sub
    return "other"


def imports_of(py: pathlib.Path) -> set[str]:
    """Absolute import names, including function-local imports (all of them
    count - laziness is not an exemption)."""
    tree = ast.parse(py.read_text(encoding="utf-8"))
    mod = module_name(py)
    pkg_parts = mod.split(".")
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                target = node.module or ""
            else:
                # relative import: resolve against the current package
                base = pkg_parts[: len(pkg_parts) - (node.level - 1)]
                if node.level == 1:
                    base = pkg_parts
                target = ".".join(base)
                if node.module:
                    target = f"{target}.{node.module}"
            if not target:
                continue
            if target == "heisenberg":
                # `from heisenberg import api` resolves to heisenberg.api;
                # the bare parent name itself is an implicit, benign import.
                for alias in node.names:
                    if alias.name in KNOWN_SUBPKGS:
                        names.add(f"heisenberg.{alias.name}")
                continue
            names.add(target)
    return names


def iter_package_py() -> list[pathlib.Path]:
    return sorted(PKG.rglob("*.py"))


def test_dependency_matrix() -> None:
    violations: list[str] = []
    for py in iter_package_py():
        layer = file_layer(py)
        for name in imports_of(py):
            target_layer = imported_layer(name)
            if target_layer is None:
                first = name.split(".")[0]
                if first == "__future__":
                    continue
                if first in sys.stdlib_module_names:
                    continue
                if first in ALLOWED_EXTERNAL.get(layer, set()):
                    continue
                violations.append(
                    f"{py.relative_to(REPO)}: layer '{layer}' imports forbidden external '{name}'"
                )
                continue
            if target_layer in ("other", "root") and target_layer == "root" and layer == "root":
                continue  # package self-reference in __init__
            if target_layer == "other":
                continue  # heisenberg.data etc: no layer semantics
            if target_layer == layer:
                continue  # intra-layer
            if target_layer in ALLOWED_INTERNAL.get(layer, set()):
                continue
            violations.append(
                f"{py.relative_to(REPO)} (layer '{layer}'): forbidden import '{name}' "
                f"(reaches layer '{target_layer}')"
            )
    assert not violations, "dependency matrix violations:\n" + "\n".join(violations)


def test_models_import_stdlib_only() -> None:
    for py in iter_package_py():
        if file_layer(py) != "models":
            continue
        for name in imports_of(py):
            first = name.split(".")[0]
            if name.startswith("heisenberg.models"):
                continue  # sibling model modules are intra-layer references
            assert first == "__future__" or first in sys.stdlib_module_names, (
                f"{py.relative_to(REPO)}: models/ must import stdlib only, found '{name}'"
            )


def test_core_is_silent() -> None:
    """core/ contains no print(), no sys.exit, no CLI/web framework imports."""
    forbidden_imports = {"argparse", "click", "typer", "fastmcp", "requests", "rich"}
    for py in iter_package_py():
        if file_layer(py) != "core":
            continue
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name) and func.id == "print":
                    raise AssertionError(f"{py.relative_to(REPO)}: core/ must not call print()")
                if (
                    isinstance(func, ast.Attribute)
                    and func.attr == "exit"
                    and isinstance(func.value, ast.Name)
                    and func.value.id == "sys"
                ):
                    raise AssertionError(f"{py.relative_to(REPO)}: core/ must not call sys.exit()")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_imports, (
                        f"{py.relative_to(REPO)}: core/ imports '{alias.name}'"
                    )
            if isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden_imports, (
                    f"{py.relative_to(REPO)}: core/ imports '{node.module}'"
                )


def test_subprocess_only_inside_engines() -> None:
    for py in iter_package_py():
        if file_layer(py) == "engines":
            continue
        for name in imports_of(py):
            assert not name.startswith("subprocess"), (
                f"{py.relative_to(REPO)}: subprocess belongs in engines/ only "
                "(a stray engine invocation outside L0 is a layering bug)"
            )


def test_no_network_libraries_in_deterministic_layers() -> None:
    network = {"requests", "httpx", "urllib", "urllib3", "socket", "http"}
    deterministic = {"models", "engines", "core", "report", "api", "root"}
    for py in iter_package_py():
        if file_layer(py) not in deterministic:
            continue
        for name in imports_of(py):
            first = name.split(".")[0]
            assert first not in network, (
                f"{py.relative_to(REPO)}: layer '{file_layer(py)}' must not import '{first}'"
            )


def test_androguard_library_confined_to_its_adapter() -> None:
    """The documented exception: androguard (Apache-2.0) may only be imported
    by engines/androguard_engine.py - nowhere else, in any layer."""
    offenders = []
    for py in iter_package_py():
        for name in imports_of(py):
            if name.split(".")[0] != "androguard":
                continue
            if py.name == "androguard_engine.py" and file_layer(py) == "engines":
                continue
            offenders.append(f"{py.relative_to(REPO)} imports '{name}'")
    assert not offenders, "androguard must stay confined to its adapter:\n" + "\n".join(offenders)


def test_every_module_has_a_layer() -> None:
    """No stray python module may sit outside the known layer packages."""
    for py in iter_package_py():
        layer = file_layer(py)
        assert layer in {"root", "api", "models", "engines", "core", "report", "cli", "mcp", "web", "other"}, (
            f"{py.relative_to(REPO)}: unclassifiable layer '{layer}'"
        )
        if layer == "other":
            raise AssertionError(f"{py.relative_to(REPO)}: module outside any layer")
