"""`heisenberg scan` (cli/scan.py).

Exit codes: 0 clean / 1 gate failed / 2 usage or engine error.
``--format json`` prints ONLY JSON on stdout (no Rich decoration).
"""

from __future__ import annotations

import sys
from pathlib import Path

import typer

from heisenberg import api
from heisenberg.models.options import OutputFormat, ScanOptions, Severity
from heisenberg.models.result import ScanResult
from heisenberg.report import render as render_result

_VALID_FORMATS = {"human", "json", "sarif", "markdown", "html", "cyclonedx"}


def run(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True),
    format: str = typer.Option(
        "human",
        "--format",
        "-f",
        help="human | json | sarif | markdown | html | cyclonedx (comma-separated).",
    ),
    output: Path = typer.Option(
        None,
        "--output",
        "-o",
        help="Directory for rendered report files (default: ./heisenberg-report).",
    ),
    fail_on: Severity | None = typer.Option(
        None, "--fail-on", help="Exit 1 when any finding is at or above this severity."
    ),
    min_tier: int | None = typer.Option(
        None, "--min-tier", help="Exit 1 when the Evidence Tier is at or above this value (0-4)."
    ),
    masvs: str | None = typer.Option(
        None, "--masvs", help="Restrict the MASVS audit to one group (e.g. NETWORK)."
    ),
    offline: bool = typer.Option(
        True, "--offline/--online", help="Stay fully offline (default) or allow engine network use."
    ),
    show_base_rates: bool = typer.Option(
        False, "--show-base-rates", help="Show the measured rate at which each rule fires on legit apps."
    ),
    capabilities: str | None = typer.Option(
        None,
        "--capabilities",
        help="Comma-separated capability ids to run (default: all). See `heisenberg doctor`.",
    ),
    engine_timeout: int = typer.Option(
        0,
        "--engine-timeout",
        help=(
            "Per-engine subprocess timeout in seconds (0 keeps the 300 s "
            "default). Use a lower bound on heavy apps so one engine "
            "cannot stall the scan - timeouts land as honest engine 'error' rows."
        ),
    ),
) -> None:
    """Scan one APK-family package and emit tiered, verified evidence."""
    formats = _parse_formats(format)
    options = ScanOptions(
        offline=offline,
        fail_on=fail_on,
        min_tier=min_tier,
        masvs_group=masvs,
        capabilities=_parse_capabilities(capabilities),
        engine_timeout_s=engine_timeout or ScanOptions.engine_timeout_s,
    )

    from heisenberg.cli import rendering

    progress = _make_progress() if "human" in formats else None
    try:
        result = api.scan(path, options=options, progress=progress)
    except api.HeisenbergError as exc:
        rendering.fail_usage(exc.message)
        return

    _emit(result, formats, output, show_base_rates)
    raise typer.Exit(_gate(result, fail_on, min_tier))


def _parse_formats(raw: str) -> set[str]:
    wanted = {part.strip() for part in raw.split(",") if part.strip()}
    unknown = wanted - _VALID_FORMATS
    if unknown:
        from heisenberg.cli import rendering

        rendering.fail_usage(f"unknown format(s): {', '.join(sorted(unknown))}")
    return wanted


def _parse_capabilities(raw: str | None) -> frozenset[str] | None:
    if raw is None:
        return None
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


def _make_progress():
    from rich.progress import Progress, SpinnerColumn, TaskProgressColumn, TextColumn

    progress = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        TaskProgressColumn(),
        console=_stderr_progress_console(),
        transient=True,
    )
    task_id = progress.add_task("starting", total=100)
    progress.start()

    def callback(stage: str, fraction: float) -> None:
        progress.update(task_id, description=stage, completed=max(0.0, min(1.0, fraction)) * 100)

    return callback


def _stderr_progress_console():
    from rich.console import Console

    return Console(stderr=True)


def _emit(
    result: ScanResult,
    formats: set[str],
    output: Path | None,
    show_base_rates: bool,
) -> None:
    from heisenberg.cli import rendering

    json_only = formats == {"json"}

    if "json" in formats:
        # ONLY JSON on stdout - never mixed with Rich decoration.
        sys.stdout.write(render_result(result, OutputFormat.JSON) + "\n")

    if "human" in formats:
        rendering.print_scan_summary(result, show_base_rates)
        rendering.print_engines(result)
        rendering.print_ledger(result)
        rendering.print_limits(result)

    file_formats = formats - {"human", "json"}
    if file_formats or (output is not None and "json" in formats):
        out_dir = output or Path("heisenberg-report")
        out_dir.mkdir(parents=True, exist_ok=True)
        _EXT = {
            "sarif": "sarif",
            "markdown": "md",
            "html": "html",
            "cyclonedx": "cdx.json",
            "json": "json",
        }
        for fmt in sorted(formats - {"human"}):
            if fmt == "json" and output is None and json_only:
                continue  # already on stdout
            fmt_enum = OutputFormat(fmt)
            content = render_result(result, fmt_enum)
            target = out_dir / f"heisenberg-report.{_EXT[fmt]}"
            target.write_text(content, encoding="utf-8")
            if "human" in formats:
                rendering.stdout_console.print(f"wrote [bold]{target}[/bold]")


def _gate(result: ScanResult, fail_on: Severity | None, min_tier: int | None) -> int:
    from heisenberg.cli import rendering
    from heisenberg.models.options import SEVERITY_RANK

    # An engine failure must NEVER look like "clean".
    for record in result.engines_used:
        if record.status == "error":
            rendering.warn(
                f"engine error while running {record.tool} for {record.capability} "
                "(see run manifest)"
            )
            return 2

    # An unreadable/malformed input must NEVER look like "clean" either -
    # with zero engines OR with all twelve installed (exit 2 is the
    # documented input/scan-error code; the verdict itself is decided
    # engine-independently by core/container.py).
    if result.input_error:
        rendering.warn("input could not be examined (invalid or unknown container)")
        return 2

    if fail_on is not None and fail_on is not Severity.NONE:
        for finding in result.findings:
            if finding.suppressed:
                continue
            if SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[fail_on]:
                return 1

    if min_tier is not None and result.tier.value >= min_tier:
        return 1

    return 0
