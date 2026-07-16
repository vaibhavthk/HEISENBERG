"""`heisenberg rule-gen` (cli/rulegen.py) - smali -> rebuild-proof regex."""

from __future__ import annotations

import sys
from pathlib import Path

import typer

from heisenberg import api
from heisenberg.report import jsonr


def run(
    from_smali: Path = typer.Option(
        ..., "--from-smali", exists=True, dir_okay=False, help="Smali fragment file."
    ),
    format: str = typer.Option("human", "--format", "-f", help="human | json"),
) -> None:
    """Convert a smali fragment into a rebuild-proof regex with self-test."""
    from heisenberg.cli import rendering

    fragment = from_smali.read_text(encoding="utf-8")
    try:
        result = api.rulegen(fragment)
    except ValueError as exc:
        rendering.fail_usage(str(exc))
        return

    if format == "json":
        sys.stdout.write(jsonr.render_dataclass(result) + "\n")
        raise typer.Exit(0)

    from rich.markup import escape

    rendering.stdout_console.print(f"[bold]pattern:[/bold] {escape(result.pattern)}")
    self_test = (
        result.self_test_matched_original
        and result.self_test_matched_renumbered
        and result.self_test_negative
    )
    verdict = "[green]PASS[/green]" if self_test else "[red]FAIL[/red]"
    rendering.stdout_console.print(
        f"self-test (match original / match renumbered / negative-control): {verdict}"
    )
    raise typer.Exit(0 if self_test else 2)
