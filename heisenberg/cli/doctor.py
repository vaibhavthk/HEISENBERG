"""`heisenberg doctor` (cli/doctor.py) - engine presence, versions, licences."""

from __future__ import annotations

import sys

import typer

from heisenberg import api
from heisenberg.report import jsonr

# Installation hint per engine, shown for MISSING engines only. Kept here so
# the doctor surface stays the single place users look for "what can I add".
# androguard is the documented in-process library exception -> pip extra.
_INSTALL_HINTS: dict[str, str] = {
    "jadx": "apt install jadx  |  brew install jadx  |  github.com/skylot/jadx/releases",
    "apktool": "apt install apktool  |  github.com/iBotPeaches/Apktool/releases",
    "androguard": "pip install 'heisenberg-apk\\[native]'",
    "apkid": "pip install apkid",
    "semgrep": "pip install semgrep",
    "quark": "pip install quark-engine",
    "trufflehog": "github.com/trufflesecurity/trufflehog/releases (or: go install github.com/trufflesecurity/trufflehog@latest)",
    "syft": "curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b ~/.local/bin",
    "grype": "curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b ~/.local/bin",
    "capa": "pip install flare-capa",
    "floss": "pip install flare-floss",
    "sootup": "apt install default-jdk  then  scripts/install-sootup.sh (jars in ~/.heisenberg/engines/sootup)",
}


def _print_engine_availability(report: api.DoctorReport) -> None:
    """Human 'Engine Availability' summary: counts, recommendation, installs.

    Heisenberg always uses whichever engines ARE installed (0..12); nothing
    is forced and no available engine is ever skipped. Missing engines get
    a per-engine install hint so users can opt in deliberately.
    """
    from rich.table import Table

    from heisenberg.cli import rendering

    total = len(report.engines)
    available = sum(1 for e in report.engines if e.available)
    missing = total - available
    available_set = {e.name for e in report.engines if e.available}

    rendering.stdout_console.print()
    rendering.stdout_console.print("[bold]Engine Availability[/bold]")
    rendering.stdout_console.print(f"Installed engines: {available}/{total}")
    rendering.stdout_console.print(f"{available} engine(s) available, {missing} engine(s) missing")

    if total == 0:
        return

    if missing == 0:
        rendering.stdout_console.print(
            "[green]All engines installed - every scan automatically uses all of them.[/green]"
        )
        return

    if available == 0:
        rendering.stdout_console.print(
            "Core built-in analysis still runs with zero engines - scans always complete."
        )
    rendering.stdout_console.print(
        "[yellow]Recommendation: install the missing engines for broader security coverage.[/yellow]"
    )
    rendering.stdout_console.print(
        "Scans automatically use every installed engine; missing ones are reported, never forced."
    )

    hints = Table(title="Installation instructions (missing engines)")
    hints.add_column("engine")
    hints.add_column("capability")
    hints.add_column("install")
    for e in report.engines:
        if e.name in available_set:
            continue
        hints.add_row(e.name, e.capability, _INSTALL_HINTS.get(e.name, "-"))
    rendering.stdout_console.print(hints)


def run(
    format: str = typer.Option(
        "json", "--format", "-f", help="json | human (json prints ONLY JSON on stdout)."
    ),
) -> None:
    """Report python, engines with versions and licences, cache dir, MCP deps.

    Never crashes when everything is missing - "not installed" rows are the
    honest answer.
    """
    if format not in ("json", "human"):
        raise typer.BadParameter(f"format must be 'json' or 'human', got '{format}'")

    report = api.doctor()

    if format == "json":
        sys.stdout.write(jsonr.render_dataclass(report) + "\n")
        raise typer.Exit(0)

    from rich.table import Table

    from heisenberg.cli import rendering

    rendering.stdout_console.print(
        f"heisenberg [bold]{report.heisenberg_version}[/bold] "
        f"(python {report.python_version})"
    )
    rendering.stdout_console.print(f"cache dir: {report.cache_dir}")
    mcp_state = "installed" if report.mcp_deps_installed else "not installed (pip install 'heisenberg-apk[mcp]')"
    rendering.stdout_console.print(f"mcp deps: {mcp_state}")
    if report.engines_hidden:
        rendering.stdout_console.print(
            "[yellow]deterministic mode: HEISENBERG_HIDE_ENGINES is set - "
            "every engine reports hidden regardless of installation[/yellow]"
        )

    table = Table(title="Engines")
    table.add_column("engine")
    table.add_column("capability")
    table.add_column("licence")
    table.add_column("status")
    table.add_column("version")
    for engine in report.engines:
        state = "[green]available[/green]" if engine.available else "[red]not installed[/red]"
        table.add_row(
            engine.name,
            engine.capability,
            engine.licence,
            state,
            engine.version or "-",
        )
    rendering.stdout_console.print(table)

    # Availability summary + optional-install guidance (counts, recommendation,
    # per-engine install hints). Engines are never forced; scans always use
    # whichever engines are installed.
    _print_engine_availability(report)

    # Operator-fed enrichment datasets (CISAGov public data, offline).
    if report.kev_entries is not None:
        rendering.stdout_console.print(
            f"kev snapshot: [green]{report.kev_entries} entries[/green] "
            f"(catalog v{report.kev_catalog_version}, source {report.kev_source})"
        )
    else:
        rendering.stdout_console.print("kev snapshot: none (heisenberg kev update)")
    if report.vulnrichment_records is not None:
        rendering.stdout_console.print(
            f"vulnrichment index: [green]{report.vulnrichment_records} records[/green]"
        )
    else:
        rendering.stdout_console.print(
            "vulnrichment index: none (heisenberg vulnrichment import <dir>)"
        )
    if report.epss_entries is not None:
        rendering.stdout_console.print(
            f"epss feed: [green]{report.epss_entries} rows[/green] "
            f"(model v{report.epss_model_version or '?'})"
        )
    else:
        rendering.stdout_console.print("epss feed: none (heisenberg epss update)")
    raise typer.Exit(0)
