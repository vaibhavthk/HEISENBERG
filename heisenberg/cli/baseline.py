"""`heisenberg baseline` (cli/baseline.py) - recorded suppressions."""

from __future__ import annotations

import typer

from heisenberg import api


def accept(
    finding_id: str = typer.Argument(..., help="Finding id, e.g. HBS-2026-0042."),
    reason: str = typer.Option(..., "--reason", help="Justification (recorded forever)."),
) -> None:
    """Accept/suppress a finding with a recorded justification."""
    from heisenberg.cli import rendering

    try:
        record = api.baseline_accept(finding_id, reason=reason, accepted_by="cli")
    except api.HeisenbergError as exc:
        rendering.fail_usage(exc.message)
        return
    rendering.stdout_console.print(
        f"suppressed [bold]{record.finding_id}[/bold] "
        f"(accepted {record.accepted_at}; reason: {record.reason})"
    )
    raise typer.Exit(0)


def list_records() -> None:
    """List accepted baseline suppressions."""
    from rich.table import Table

    from heisenberg.cli import rendering

    try:
        records = api.baseline_list()
    except api.HeisenbergError as exc:
        rendering.fail_usage(exc.message)
        return

    table = Table(title="Baselines")
    table.add_column("finding id")
    table.add_column("accepted at")
    table.add_column("by")
    table.add_column("reason", overflow="fold")
    if not records:
        table.add_row("-", "-", "-", "no baselines recorded")
    for record in records:
        table.add_row(record.finding_id, record.accepted_at, record.accepted_by, record.reason)
    rendering.stdout_console.print(table)
    raise typer.Exit(0)
