"""`heisenberg measure` (cli/measure.py) - the measured base-rate harness.

Subcommands:

* ``run CORPUS_DIR --label legit-2026`` - scan every app in the corpus,
  measure per-rule fire rates, persist the overlay;
* ``report`` - show the measured rates (liars flagged);
* ``export --format json|csv`` - machine-readable dump.

This is how base rates stop being ``null``: a rule that fires on 3/201
legitimate apps can never again raise the Evidence Tier (the Tier Law
already enforces it - this command produces the measurements that make
the numbers REAL).
"""

from __future__ import annotations

import sys
from pathlib import Path

import typer

from heisenberg import api
from heisenberg.models.options import ScanOptions
from heisenberg.report import jsonr

measure_app = typer.Typer(help="Measured rule base rates (the anti-inflation harness).")

_CORPUS_SUFFIXES = (".apk", ".aab", ".xapk", ".apkm", ".apks", ".zip", ".jar")


def _corpus_files(corpus_dir: Path) -> list[Path]:
    if corpus_dir.is_file():
        return [corpus_dir]
    return sorted(
        path for path in corpus_dir.iterdir() if path.is_file() and path.suffix.lower() in _CORPUS_SUFFIXES
    )


@measure_app.command(name="run")
def run(
    corpus: Path = typer.Argument(..., exists=True, readable=True),
    label: str = typer.Option("corpus", "--label", help="Corpus label recorded with every rate."),
    format: str = typer.Option("human", "--format", help="human | json (json prints ONLY JSON)."),
    engines: bool = typer.Option(
        True,
        "--engines/--no-engines",
        help=(
            "Run engine-backed capabilities too (full honesty, slow). "
            "--no-engines measures the in-process rules only - base rates "
            "are rule statistics, so this is the fast, methodologically "
            "sufficient scope."
        ),
    ),
    capabilities: str = typer.Option(
        None,
        "--capabilities",
        help="Comma-separated capability ids to measure (default: all in-process + engines).",
    ),
    merge: bool = typer.Option(
        False,
        "--merge/--replace",
        help=(
            "Merge this measurement with the persisted one (multi-scope "
            "corpora: full-corpus --no-engines pass + engine-scoped sample). "
            "A rule measured in both passes carries the newest rate."
        ),
    ),
    engine_timeout: int = typer.Option(
        0,
        "--engine-timeout",
        help=(
            "Per-engine timeout (seconds) for ENGINE-scoped measurement "
            "batches. 0 keeps the scan default (300 s). Use a lower bound "
            "(e.g. 150) so one heavy app cannot stall a batch - the "
            "timeouts land as honest engine 'error' rows."
        ),
    ),
) -> None:
    """Scan a corpus of known-legitimate apps and measure rule fire rates."""
    files = _corpus_files(corpus)
    if not files:
        from heisenberg.cli import rendering

        rendering.fail_usage(f"no corpus files (apk/aab/xapk/zip) under {corpus}")
        return

    selected: frozenset[str] | None = None
    if capabilities:
        requested = {part.strip() for part in capabilities.split(",") if part.strip()}
        unknown = {cap for cap in requested if not api.capability_known(cap)}
        if unknown:
            from heisenberg.cli import rendering

            rendering.fail_usage(f"unknown capability ids: {', '.join(sorted(unknown))}")
            return
        selected = frozenset(requested)
    elif not engines:
        selected = frozenset(api.capability_scope(engines=False))

    scan_options = ScanOptions(capabilities=selected)
    if engine_timeout > 0:
        scan_options = ScanOptions(capabilities=selected, engine_timeout_s=engine_timeout)

    try:
        measurement = api.measure_corpus(
            files, label=label, options=scan_options, merge=merge
        )
    except api.HeisenbergError as exc:
        from heisenberg.cli import rendering

        rendering.fail_usage(exc.message)
        return

    if format == "json":
        sys.stdout.write(jsonr.render_dataclass(measurement) + "\n")
        raise typer.Exit(0)

    from heisenberg.cli import rendering

    rendering.stdout_console.print(
        f"measured [bold]{len(measurement.apps)}[/bold] apps "
        f"({label}): [bold]{len(measurement.rates)}[/bold] distinct rules fired"
    )
    _print_rates(measurement)
    raise typer.Exit(0)


@measure_app.command(name="report")
def report(
    format: str = typer.Option("human", "--format", help="human | json."),
) -> None:
    """Show the persisted measured base rates (liars flagged)."""
    measurement = api.base_rate_report()
    if measurement is None:
        from heisenberg.cli import rendering

        rendering.stdout_console.print(
            "no measurement yet - run [bold]heisenberg measure run CORPUS_DIR[/bold] "
            "over a corpus of known-legitimate apps first"
        )
        raise typer.Exit(0)

    if format == "json":
        sys.stdout.write(jsonr.render_dataclass(measurement) + "\n")
        raise typer.Exit(0)

    from heisenberg.cli import rendering

    rendering.stdout_console.print(
        f"corpus '{measurement.label}' measured at {measurement.measured_at}"
    )
    _print_rates(measurement)
    raise typer.Exit(0)


@measure_app.command(name="export")
def export(
    format: str = typer.Option("json", "--format", help="json | csv."),
    output: Path = typer.Option(
        None, "--output", "-o", help="Write to a file instead of stdout."
    ),
) -> None:
    """Export the measured rates (json = the models, csv = flat table)."""
    measurement = api.base_rate_report()
    if measurement is None:
        from heisenberg.cli import rendering

        rendering.fail_usage("nothing to export: no measurement has been run yet")
        return

    if format == "json":
        text = jsonr.render_dataclass(measurement)
    elif format == "csv":
        rows = ["rule_id,fires_on,corpus_size,rate,label,measured_at"]
        for rate in measurement.rates:
            fraction = f"{rate.fires_on / rate.corpus_size:.4f}" if rate.corpus_size else ""
            rows.append(
                ",".join(
                    (
                        rate.rule_id,
                        str(rate.fires_on),
                        str(rate.corpus_size),
                        fraction,
                        rate.corpus_label or "",
                        rate.measured_at or "",
                    )
                )
            )
        text = "\n".join(rows) + "\n"
    else:
        from heisenberg.cli import rendering

        rendering.fail_usage(f"unknown export format: {format}")
        return

    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
        from heisenberg.cli import rendering

        rendering.stdout_console.print(f"wrote [bold]{output}[/bold]")
    else:
        sys.stdout.write(text)
    raise typer.Exit(0)


def _print_rates(measurement) -> None:
    from rich.table import Table

    from heisenberg.cli import rendering

    table = Table(title=f"Rule base rates ({measurement.label})")
    table.add_column("rule")
    table.add_column("fires_on", justify="right")
    table.add_column("corpus", justify="right")
    table.add_column("rate", justify="right")
    table.add_column("verdict")
    for rate in measurement.rates:
        fraction = (rate.fires_on / rate.corpus_size) if rate.corpus_size else 0
        liar = rate.fires_on > 0
        verdict = "[red]liar - can never raise the tier[/red]" if liar else "[green]clean[/green]"
        table.add_row(
            rate.rule_id,
            str(rate.fires_on),
            str(rate.corpus_size),
            f"{fraction:.1%}",
            verdict,
        )
    rendering.stdout_console.print(table)
    if not measurement.rates:
        rendering.stdout_console.print("no rules fired on this corpus")
