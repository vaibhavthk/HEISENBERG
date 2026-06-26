"""`heisenberg batch` (cli/batch.py) - scan a directory of packages."""

from __future__ import annotations

import csv
from pathlib import Path

import typer

from heisenberg import api
from heisenberg.models.options import SEVERITY_RANK, ScanOptions, Severity
from heisenberg.models.result import TIER_LABELS, ScanResult

_PATTERNS = ("*.apk", "*.aab", "*.xapk", "*.apkm", "*.apks")


def run(
    directory: Path = typer.Argument(..., exists=True, file_okay=False),
    fail_on: Severity = typer.Option(Severity.NONE, "--fail-on"),
    min_tier: int = typer.Option(None, "--min-tier", help="Exit 1 if any result tier >= this."),
    csv_path: Path = typer.Option(None, "--csv", help="Write a results CSV to this path."),
    offline: bool = typer.Option(True, "--offline/--online"),
    engine_timeout: int = typer.Option(
        0,
        "--engine-timeout",
        help=(
            "Per-engine subprocess timeout in seconds (0 keeps the 300 s "
            "default). On a corpus, a timeout lands as an honest engine "
            "'error' row for THAT app only - the batch continues."
        ),
    ),
) -> None:
    """Scan every APK-family file in a directory; one gate verdict for all."""
    from heisenberg.cli import rendering

    targets = sorted({p for pattern in _PATTERNS for p in directory.glob(pattern)})
    if not targets:
        rendering.fail_usage(f"no APK-family files found in {directory}")
        return

    scan_options = ScanOptions(offline=offline, engine_timeout_s=engine_timeout or 300)
    results: list[tuple[Path, ScanResult]] = []
    exit_code = 0
    for target in targets:
        try:
            result = api.scan(target, options=scan_options)
        except api.HeisenbergError as exc:
            rendering.warn(f"{target.name}: {exc.message}")
            exit_code = max(exit_code, 2)
            continue
        results.append((target, result))
        for record in result.engines_used:
            if record.status == "error":
                exit_code = max(exit_code, 2)
        # An unreadable/malformed input must NEVER look like "clean" -
        # engine-independent (core/container.py verdict), so a corrupt app
        # costs the batch exit 2 with zero engines and with all twelve.
        # The batch still continues: one bad file never kills the run.
        if result.input_error:
            rendering.warn(f"{target.name}: container could not be examined (input error)")
            exit_code = max(exit_code, 2)

    from rich.table import Table

    table = Table(title=f"Batch: {directory}")
    table.add_column("file", overflow="fold")
    table.add_column("tier")
    table.add_column("verdict")
    table.add_column("findings")
    for target, result in results:
        findings = len([f for f in result.findings if not f.suppressed])
        table.add_row(
            str(target),
            str(result.tier.value),
            TIER_LABELS.get(result.tier, "unknown"),
            str(findings),
        )
    rendering.stdout_console.print(table)

    if csv_path is not None and results:
        with open(csv_path, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=_CSV_FIELDS)
            writer.writeheader()
            for target, result in results:
                writer.writerow(_csv_row(target, result))
        rendering.stdout_console.print(f"wrote [bold]{csv_path}[/bold]")

    # batch gate: severity + tier across every result
    if fail_on is not Severity.NONE:
        for _, result in results:
            for finding in result.findings:
                if finding.suppressed:
                    continue
                if SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[fail_on]:
                    exit_code = max(exit_code, 1)
    if min_tier is not None:
        for _, result in results:
            if result.tier.value >= min_tier:
                exit_code = max(exit_code, 1)

    raise typer.Exit(exit_code)


_CSV_FIELDS = ["file", "sha256", "tier", "tier_label", "findings", "covered", "not_checked"]


def _csv_row(target: Path, result: ScanResult) -> dict:
    return {
        "file": str(target),
        "sha256": result.sha256 or "",
        "tier": result.tier.value,
        "tier_label": TIER_LABELS.get(result.tier, "unknown"),
        "findings": len([f for f in result.findings if not f.suppressed]),
        "covered": sum(1 for e in result.ledger.entries if e.status == "covered"),
        "not_checked": sum(1 for e in result.ledger.entries if e.status == "not_checked"),
    }
