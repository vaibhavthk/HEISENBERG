"""`heisenberg vulnrichment` (cli/vulnrichment.py) - CISA CVE enrichment import.

``heisenberg vulnrichment import <checkout>`` walks a local
github.com/cisagov/vulnrichment checkout (CC0-1.0 data: SSVC decisions,
CVSS, CWE, exploitation state per CVE record) into the cache index.
Scan-time, matching CVE findings carry the enrichment as context - never
as tier evidence.
"""

from __future__ import annotations

from pathlib import Path

import typer

from heisenberg import api

vulnrichment_app = typer.Typer(help="CISA vulnrichment imports (offline, local checkout).")


@vulnrichment_app.command(name="import")
def import_checkout(
    checkout: Path = typer.Argument(
        ..., exists=True, readable=True, help="A local clone of cisagov/vulnrichment."
    ),
) -> None:
    """Import a local vulnrichment checkout into the cache index."""
    from heisenberg.cli import rendering

    try:
        info = api.vulnrichment_import(checkout)
    except api.HeisenbergError as exc:
        rendering.fail_usage(exc.message)
        return
    rendering.stdout_console.print(
        f"vulnrichment index: [bold]{info['records']}[/bold] records -> {info['path']}"
    )
    raise typer.Exit(0)


@vulnrichment_app.command(name="show")
def show() -> None:
    """The imported index (or the honest 'none imported')."""
    from heisenberg.cli import rendering

    records = api.vulnrichment_records()
    if records is None:
        rendering.stdout_console.print(
            "no vulnrichment index imported - "
            "[bold]git clone https://github.com/cisagov/vulnrichment[/bold] then "
            "[bold]heisenberg vulnrichment import <dir>[/bold]"
        )
        raise typer.Exit(0)
    rendering.stdout_console.print(f"vulnrichment index: [bold]{len(records)}[/bold] records")
    raise typer.Exit(0)
