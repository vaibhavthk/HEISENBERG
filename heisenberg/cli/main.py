"""Typer application (cli/main.py) - the entry point `heisenberg`.

Command surface: scan, diff, batch, mcp, doctor, skill install, rule-gen,
baseline.
"""

from __future__ import annotations

import typer

from heisenberg import __version__
from heisenberg.cli import (
    batch,
    diff,
    doctor,
    epss,
    ioc,
    kev,
    mcp_cmd,
    measure,
    rendering,
    rulegen,
    scan,
    skill,
    vulnrichment,
)
from heisenberg.cli import web as web_cmd

app = typer.Typer(
    name="heisenberg",
    help=(
        "Breaking bad APKs, one evidence at a time.\n\n"
        "Deterministic offline Android APK static analysis with verifiable "
        "evidence, measured base rates and an honest coverage ledger."
    ),
    no_args_is_help=True,
    invoke_without_command=True,
    add_completion=False,
)


@app.callback()
def _root(
    version: bool = typer.Option(
        False, "--version", help="Print heisenberg version and exit."
    ),
) -> None:
    """Heisenberg - Android APK static analysis (CLI-first, MCP-thin)."""
    if version:
        rendering.console_print_version(__version__)
        raise typer.Exit(0)


# -- command registration ---------------------------------------------------

app.command(name="scan")(scan.run)
app.command(name="diff")(diff.run)
app.command(name="batch")(batch.run)
app.command(name="doctor")(doctor.run)
app.command(name="mcp")(mcp_cmd.run)
app.command(name="rule-gen")(rulegen.run)
app.command(name="web")(web_cmd.run)
app.add_typer(skill.skill_app, name="skill")
app.add_typer(measure.measure_app, name="measure")
app.add_typer(kev.kev_app, name="kev")
app.add_typer(vulnrichment.vulnrichment_app, name="vulnrichment")
app.add_typer(ioc.ioc_app, name="ioc")
app.add_typer(epss.epss_app, name="epss")


def _build_baseline_app() -> typer.Typer:
    from heisenberg.cli import baseline as baseline_module

    sub = typer.Typer(help="Baseline suppressions (recorded, with justification).")
    sub.command(name="accept")(baseline_module.accept)
    sub.command(name="list")(baseline_module.list_records)
    return sub


app.add_typer(_build_baseline_app(), name="baseline")


def main() -> None:  # console_scripts entry point
    app()


if __name__ == "__main__":
    main()
