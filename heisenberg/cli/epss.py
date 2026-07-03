"""`heisenberg epss` (cli/epss.py) - FIRST EPSS scores (offline snapshot).

Subcommands:
  * ``update [--source feed|FILE|URL]`` - fetch/import the EPSS feed
    (the networked step; a local file works fully offline);
  * ``show`` - feed provenance (model version, score date, rows);
  * ``match CVE-...`` - quick lookup of one CVE.

EPSS is PRIORITISATION data: scan-time enrichment attaches the score to
CVE findings, NEVER tier evidence - a high score estimates exploitation
probability in the wild, it does not prove this app is affected.
"""

from __future__ import annotations

import sys
from pathlib import Path

import typer

from heisenberg import api
from heisenberg.report import jsonr

epss_app = typer.Typer(help="FIRST EPSS scores (offline snapshot).")

# The CLI layer owns the network (deterministic layers stay offline - the
# layer law test enforces it).
EPSS_SOURCES: dict[str, str] = {
    "feed": "https://epss.cyentia.com/epss_scores-current.csv.gz",
}


def _fetch_bytes(source: str) -> bytes:
    """Resolve the source to raw feed bytes: URL key | http URL | local file."""
    url = EPSS_SOURCES.get(source, source if source.startswith("http") else None)
    if url:
        import urllib.request

        try:
            with urllib.request.urlopen(url, timeout=120) as response:  # noqa: S310
                return response.read()
        except (OSError, ValueError) as exc:
            raise api.HeisenbergError("epss-update", f"could not fetch {source}: {exc}") from exc
    path = Path(source)
    try:
        return path.read_bytes()
    except OSError as exc:
        raise api.HeisenbergError("epss-import", f"could not read {source}: {exc}") from exc


@epss_app.command(name="update")
def update(
    source: str = typer.Option(
        "feed",
        "--source",
        help="feed | an https URL | a local epss_scores CSV(.gz) file.",
    ),
) -> None:
    """Fetch or import the FIRST EPSS feed into the cache (networked step)."""
    from heisenberg.cli import rendering

    try:
        raw = _fetch_bytes(source)
        info = api.epss_update(raw, source=source)
    except api.HeisenbergError as exc:
        rendering.fail_usage(exc.message)
        return
    rendering.stdout_console.print(
        f"EPSS feed: [bold]{info['entries']}[/bold] rows "
        f"(model v{info['model_version'] or '?'}, scored {info['score_date'] or '?'}) "
        f"from [bold]{info['source']}[/bold] -> {info['path']}"
    )
    raise typer.Exit(0)


@epss_app.command(name="show")
def show() -> None:
    """Feed provenance (or the honest 'none imported')."""
    from heisenberg.cli import rendering

    info = api.epss_snapshot_info()
    if info is None:
        rendering.stdout_console.print("no EPSS feed imported - run [bold]heisenberg epss update[/bold]")
        raise typer.Exit(0)
    rendering.stdout_console.print(
        f"EPSS feed: [bold]{info['entries']}[/bold] rows, "
        f"model v{info['model_version'] or '?'}, scored {info['score_date'] or '?'}"
    )
    raise typer.Exit(0)


@epss_app.command(name="match")
def match(
    cve: str = typer.Argument(..., help="CVE id, e.g. CVE-2026-1234"),
    format: str = typer.Option("human", "--format", help="human | json."),
) -> None:
    """Look one CVE up in the imported feed."""
    from heisenberg.cli import rendering

    try:
        score = api.epss_match(cve)
    except api.UsageError as exc:
        rendering.fail_usage(exc.message)
        return
    if score is None:
        if format == "json":
            sys.stdout.write('{"cve": "' + cve + '", "epss": null}\n')
            raise typer.Exit(1)
        rendering.stdout_console.print(f"[green]{cve} not in the imported EPSS feed[/green]")
        raise typer.Exit(1)

    if format == "json":
        sys.stdout.write(jsonr.render_dataclass(_score_answer(score)) + "\n")
        raise typer.Exit(0)

    rendering.stdout_console.print(
        f"[bold]{score['cve']}[/bold]: EPSS [red]{score['epss']}[/red] "
        f"(percentile {score['percentile']})"
    )
    rendering.stdout_console.print("  " + score["note"])
    raise typer.Exit(0)


def _score_answer(score: dict):
    from dataclasses import dataclass

    @dataclass(frozen=True)
    class EpssAnswer:  # noqa: D401 - CLI answer shape
        cve: str
        epss: str
        percentile: str

    return EpssAnswer(
        cve=score["cve"], epss=score["epss"], percentile=score["percentile"]
    )
