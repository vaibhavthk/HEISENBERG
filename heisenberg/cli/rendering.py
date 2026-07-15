"""Shared CLI rendering helpers (cli/rendering.py).

Rich tables + progress + plain mode. Nothing here touches the facade; it
only draws what the facade already returned.
"""

from __future__ import annotations

import typer
from rich.console import Console

from heisenberg.models.result import TIER_LABELS, ScanResult, Tier

# stdout console for human output; stderr console for diagnostics.
stdout_console = Console()
stderr_console = Console(stderr=True, highlight=False)

_TIER_STYLE: dict[Tier, str] = {
    Tier.T0: "bright_black",
    Tier.T1: "green",
    Tier.T2: "yellow",
    Tier.T3: "red",
    Tier.T4: "bold red",
}


def console_print_version(version: str) -> None:
    stdout_console.print(f"heisenberg {version}", highlight=False)


def print_scan_summary(result: ScanResult, show_base_rates: bool = False) -> None:
    from rich.panel import Panel
    from rich.table import Table

    tier = result.tier
    meta: list[str] = []
    if result.package_name:
        meta.append(f"[bold]package[/bold] {result.package_name}"
                    + (f" (v{result.version_name})" if result.version_name else ""))
    if result.signer is not None:
        line = f"[bold]signer[/bold] {result.signer.scheme}"
        if result.signer.cert_subject:
            line += f" - {result.signer.cert_subject}"
        if result.signer.reference_key:
            line += f" - refkey {result.signer.reference_key}"
        meta.append(line)
    if result.manifest is not None and result.manifest.parse_status != "parsed":
        meta.append(f"[bold]manifest[/bold] {result.manifest.parse_status}")
    if meta:
        stdout_console.print(Panel("\n".join(meta), title="Identity", border_style="blue"))
    stdout_console.print(
        Panel(
            f"[bold]{tier.value} - {TIER_LABELS.get(tier, 'unknown')}[/bold]\n{result.tier_reason}",
            title=f"Target: {result.path}",
            border_style=_TIER_STYLE.get(tier, "white"),
        )
    )

    table = Table(title="Findings", show_lines=False)
    table.add_column("id", overflow="fold")
    table.add_column("rule", overflow="fold")
    table.add_column("title", overflow="fold")
    table.add_column("sev")
    table.add_column("verified")
    if show_base_rates:
        table.add_column("base rate", overflow="fold")
    for finding in result.findings:
        if finding.suppressed:
            continue
        base_rate = finding.base_rate
        rate = (
            "not measured"
            if base_rate is None
            else f"{base_rate.fires_on}/{base_rate.corpus_size} legit apps"
        )
        row = [
            finding.id,
            finding.rule,
            finding.title,
            finding.severity.value,
            "true" if finding.verified else "false",
        ]
        if show_base_rates:
            row.append(rate)
        table.add_row(*row)
    if not result.findings:
        table.add_row("-", "-", "None. Nothing established.", "-", "-")
    stdout_console.print(table)


def print_ledger(result: ScanResult) -> None:
    from rich.table import Table

    table = Table(title="Coverage ledger (what was and was not checked)")
    table.add_column("capability", overflow="fold")
    table.add_column("status")
    table.add_column("reason", overflow="fold")
    for entry in result.ledger.entries:
        style = {"covered": "green", "partial": "yellow"}.get(entry.status, "red")
        table.add_row(entry.capability, f"[{style}]{entry.status}[/{style}]", entry.reason or "")
    stdout_console.print(table)


def print_engines(result: ScanResult) -> None:
    if not result.engines_used:
        return
    from rich.table import Table

    table = Table(title="Engines")
    table.add_column("capability")
    table.add_column("tool")
    table.add_column("status")
    table.add_column("licence")
    for record in result.engines_used:
        style = {"ok": "green", "stub": "yellow", "error": "bold red"}.get(record.status, "red")
        table.add_row(record.capability, record.tool, f"[{style}]{record.status}[/{style}]", record.licence)
    stdout_console.print(table)


def print_limits(result: ScanResult) -> None:
    from rich.panel import Panel

    if result.limits:
        stdout_console.print(Panel("\n".join(f"- {limit}" for limit in result.limits), title="Limits"))


def warn(message: str) -> None:
    stderr_console.print(f"[yellow]warning:[/yellow] {message}", highlight=False)


def fail_usage(message: str) -> None:
    stderr_console.print(f"[red]error:[/red] {message}", highlight=False)
    raise typer.Exit(2)
