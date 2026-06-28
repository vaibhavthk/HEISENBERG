"""`heisenberg diff` (cli/diff.py) - package delta (signing, manifest, findings)."""

from __future__ import annotations

from pathlib import Path

import typer

from heisenberg import api
from heisenberg.models.options import DiffOptions, ScanOptions
from heisenberg.report import jsonr


def run(
    old: Path = typer.Argument(..., exists=True, dir_okay=False),
    new: Path = typer.Argument(..., exists=True, dir_okay=False),
    format: str = typer.Option("json", "--format", "-f", help="json | human"),
) -> None:
    """Compare two packages and print the delta."""
    if format not in ("json", "human"):
        raise typer.BadParameter(f"format must be 'json' or 'human', got '{format}'")
    options = ScanOptions()
    diff_options = DiffOptions()
    try:
        result = api.diff(old, new, options=options)
    except api.HeisenbergError as exc:
        from heisenberg.cli import rendering

        rendering.fail_usage(exc.message)
        return

    if format == "json":
        import sys

        sys.stdout.write(jsonr.render_dataclass(result) + "\n")
    else:
        _print_human(result, diff_options)
    raise typer.Exit(0)


def _print_human(result, _diff_options: DiffOptions) -> None:
    from rich.table import Table

    from heisenberg.cli import rendering

    rendering.stdout_console.print(
        f"[bold]diff[/bold] {result.old_path} -> {result.new_path}"
    )
    table = Table(title="Delta")
    table.add_column("change")
    table.add_column("section")
    table.add_column("key", overflow="fold")
    table.add_column("detail", overflow="fold")
    if not result.entries:
        table.add_row("-", "-", "-", "no differences detected at this analysis depth")
    for entry in result.entries:
        style = {"added": "green", "removed": "red", "changed": "yellow"}.get(entry.kind, "white")
        table.add_row(
            f"[{style}]{entry.kind}[/{style}]",
            entry.section,
            entry.key,
            entry.detail or "-",
        )
    rendering.stdout_console.print(table)
