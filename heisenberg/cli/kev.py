"""`heisenberg kev` (cli/kev.py) - CISA Known Exploited Vulnerabilities.

Subcommands:
  * ``update [--source cisa|kev-data|URL|FILE]`` - fetch/import a snapshot
    (the only networked step in Heisenberg; the kev-data mirror works
    where cisa.gov is blocked);
  * ``show`` - snapshot provenance + entry counts;
  * ``match CVE-...`` - quick lookup of one CVE.

KEV is PRIORITISATION data: scan-time enrichment marks matching CVE
findings and escalates their severity, but NEVER the Evidence Tier - a
KEV listing says "exploited in the wild somewhere", not "exploited in
this app" (the honesty rule from the CISAGov review, honoured verbatim).
"""

from __future__ import annotations

import sys
from pathlib import Path

import typer

from heisenberg import api
from heisenberg.report import jsonr

kev_app = typer.Typer(help="CISA Known Exploited Vulnerabilities (offline snapshot).")

# The CLI layer owns the network (the deterministic layers stay offline -
# enforced by the layer law test). cisa.gov blocks some offline networks;
# the kev-data mirror carries the identical document.
KEV_SOURCES: dict[str, str] = {
    "cisa": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "kev-data": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
}


def _fetch(source: str) -> str:
    """Resolve the source to snapshot text: URL key | http URL | local file."""
    url = KEV_SOURCES.get(source, source if source.startswith("http") else None)
    if url:
        import urllib.request

        try:
            with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310
                return response.read().decode("utf-8", "replace")
        except (OSError, ValueError) as exc:
            raise api.HeisenbergError("kev-update", f"could not fetch {source}: {exc}") from exc
    path = Path(source)
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise api.HeisenbergError("kev-import", f"could not read {source}: {exc}") from exc


@kev_app.command(name="update")
def update(
    source: str = typer.Option(
        "kev-data",
        "--source",
        help="cisa | kev-data | an https URL | a local snapshot file.",
    ),
) -> None:
    """Fetch or import a KEV snapshot into the cache (the networked step)."""
    from heisenberg.cli import rendering

    try:
        text = _fetch(source)
        info = api.kev_update(text, source=source)
    except api.HeisenbergError as exc:
        rendering.fail_usage(exc.message)
        return
    rendering.stdout_console.print(
        f"KEV snapshot: [bold]{info['entries']}[/bold] entries "
        f"(catalog v{info['catalog_version']}, released {info['date_released']}) "
        f"from [bold]{info['source']}[/bold] -> {info['path']}"
    )
    raise typer.Exit(0)


@kev_app.command(name="show")
def show(format: str = typer.Option("human", "--format", help="human | json.")) -> None:
    """Snapshot provenance + counts (or the honest 'none imported')."""
    from heisenberg.cli import rendering

    snapshot = api.kev_snapshot()
    if snapshot is None:
        rendering.stdout_console.print(
            "no KEV snapshot imported - run [bold]heisenberg kev update[/bold]"
        )
        raise typer.Exit(0)
    if format == "json":
        sys.stdout.write(
            "{"
            f'"entries": {len(snapshot)}, '
            f'"catalog_version": "{snapshot.catalog_version}", '
            f'"date_released": "{snapshot.date_released}", '
            f'"source": "{snapshot.source}"'
            "}\n"
        )
        raise typer.Exit(0)
    rendering.stdout_console.print(
        f"KEV snapshot: [bold]{len(snapshot)}[/bold] entries, "
        f"catalog v{snapshot.catalog_version}, released {snapshot.date_released}"
    )
    raise typer.Exit(0)


@kev_app.command(name="match")
def match(
    cve: str = typer.Argument(..., help="CVE id, e.g. CVE-2026-1234"),
    format: str = typer.Option("human", "--format", help="human | json."),
) -> None:
    """Look one CVE up in the imported snapshot."""
    from heisenberg.cli import rendering

    try:
        entry = api.kev_match(cve)
    except api.HeisenbergError as exc:
        rendering.fail_usage(exc.message)
        return
    if entry is None:
        if format == "json":
            sys.stdout.write('{"cve": "' + cve + '", "kev": false}\n')
            raise typer.Exit(1)
        rendering.stdout_console.print(f"[green]{cve} is not in the KEV catalogue[/green]")
        raise typer.Exit(1)

    if format == "json":
        sys.stdout.write(jsonr.render_dataclass(_entry_as_dataclass(entry)) + "\n")
        raise typer.Exit(0)

    from rich.table import Table

    table = Table(title=f"KEV entry {entry['cve']}")
    for key, value in entry.items():
        table.add_row(key, str(value)[:110])
    rendering.stdout_console.print(table)
    raise typer.Exit(0)


def _entry_as_dataclass(entry: dict):
    """Small ad-hoc dataclass so jsonr renders the lookup result."""
    from dataclasses import dataclass

    @dataclass(frozen=True)
    class KevAnswer:  # noqa: D401 - CLI answer shape
        cve: str
        vendor: str
        product: str
        date_added: str
        due_date: str
        ransomware_use: str
        vulnerability_name: str
        required_action: str

    return KevAnswer(
        cve=entry["cve"],
        vendor=entry["vendor"],
        product=entry["product"],
        date_added=entry["date_added"],
        due_date=entry["due_date"],
        ransomware_use=entry["ransomware_use"],
        vulnerability_name=entry["vulnerability_name"],
        required_action=entry["required_action"],
    )
