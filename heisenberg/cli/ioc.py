"""`heisenberg ioc` (cli/ioc.py) - operator-supplied IoC hash scanning.

``heisenberg ioc scan app.apk --list indicators.txt`` hashes the whole APK
AND every container member (md5/sha1/sha256) and matches them against the
operator's list - the dependency-free idea of cisagov/ioc-scanner (MIT)
with Heisenberg's honesty rules:

  * NO bundled hashes (an indicator list is operator intelligence);
  * whole-file match -> tier 4 (byte-identical to a known-bad sample);
  * embedded member match -> tier 2 (known-bad artifact riding inside);
  * no match -> tier 1, with the caveat "this list only", never "clean".

Exit code: 0 analysed, 1 no indicator matched (the list verdict), 2 usage.
"""

from __future__ import annotations

import sys
from pathlib import Path

import typer

from heisenberg import api
from heisenberg.report import jsonr

ioc_app = typer.Typer(help="IoC hash scanning (operator-supplied lists).")


@ioc_app.command(name="scan")
def scan(
    target: Path = typer.Argument(..., exists=True, readable=True, help="APK to hash and match."),
    ioc_list: Path = typer.Option(
        ..., "--list", "-l", exists=True, readable=True, help="IoC list file (md5/sha1/sha256 per line)."
    ),
    format: str = typer.Option("human", "--format", help="human | json (json prints ONLY JSON)."),
) -> None:
    """Hash an APK (file + every member) and match an operator IoC list."""
    from heisenberg.cli import rendering

    try:
        text = ioc_list.read_text(encoding="utf-8")
    except OSError as exc:
        rendering.fail_usage(f"could not read the IoC list: {exc}")
        return
    try:
        report = api.ioc_scan(target, text)
    except api.HeisenbergError as exc:
        rendering.fail_usage(exc.message)
        return

    if format == "json":
        sys.stdout.write(jsonr.render_dataclass(report) + "\n")
        raise typer.Exit(0 if report.matches else 1)

    verdict = {
        4: "[red]TIER 4 - whole-file match: the APK IS a known-bad sample[/red]",
        2: "[red]TIER 2 - known-bad artifact embedded in the container[/red]",
        1: "[green]TIER 1 - no indicator matched (this list only)[/green]",
    }[report.tier]
    rendering.stdout_console.print(
        f"[bold]{target.name}[/bold] sha256={report.sha256[:16]}... "
        f"{report.indicators} indicators, {report.members_scanned} members"
    )
    for match in report.matches:
        where = "whole file" if not match.entry else match.entry
        label = f" ({match.label})" if match.label else ""
        rendering.stdout_console.print(
            f"  [red]HIT[/red] {match.alg} {match.digest[:16]}... in {where}{label}"
        )
    rendering.stdout_console.print(verdict)
    raise typer.Exit(0 if report.matches else 1)
