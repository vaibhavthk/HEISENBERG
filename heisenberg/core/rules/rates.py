"""Measured rule base rates (core/rules/rates.py) - pure, no I/O.

The measurement harness (api.measure_corpus, CLI ``heisenberg measure``)
scans a labelled corpus of APKs and records, per rule, on how many apps
the rule fired. The resulting overlay is persisted by the facade (cache
``base-rates.json``) and applied at load time, so every Finding carries
either a MEASURED rate or an honest ``None`` - a number is never invented.

Laws:

* ``fires_on`` only counts apps the corpus actually scanned;
* a rule that fired on at least one corpus app is flagged ``liar`` by
  ``flagged_liars()`` for the report (and the Tier Law already stops it
  from ever raising the Evidence Tier);
* the overlay NEVER edits rule semantics - only the measured rate.
"""

from __future__ import annotations

from heisenberg.core.rules.loader import RuleSpec
from heisenberg.models.finding import BaseRate
from heisenberg.models.result import CorpusAppResult, CorpusMeasurement, RuleRate


def aggregate(
    apps: tuple[CorpusAppResult, ...],
    *,
    label: str,
    measured_at: str | None = None,
    note: str | None = None,
) -> CorpusMeasurement:
    """Fold per-app fired-rule sets into per-rule rates."""
    corpus_size = len(apps)
    fired_counts: dict[str, int] = {}
    for app in apps:
        for rule_id in sorted(set(app.fired_rules)):
            fired_counts[rule_id] = fired_counts.get(rule_id, 0) + 1
    rates = tuple(
        RuleRate(
            rule_id=rule_id,
            fires_on=count,
            corpus_size=corpus_size,
            measured_at=measured_at,
            corpus_label=label,
        )
        for rule_id, count in sorted(fired_counts.items())
    )
    return CorpusMeasurement(
        label=label,
        apps=apps,
        rates=rates,
        measured_at=measured_at,
        note=note,
    )


def flagged_liars(measurement: CorpusMeasurement) -> tuple[RuleRate, ...]:
    """Rules that fired on at least one corpus app - the measured liars."""
    return tuple(rate for rate in measurement.rates if rate.fires_on > 0)


def apply_overlay(
    specs: tuple[RuleSpec, ...],
    rates: dict[str, RuleRate],
) -> tuple[RuleSpec, ...]:
    """Apply measured rates over loaded rule specs (measurement wins, else None)."""
    from dataclasses import replace as _replace

    out: list[RuleSpec] = []
    for spec in specs:
        rate = rates.get(spec.id)
        if rate is None or rate.corpus_size <= 0:
            out.append(spec)
            continue
        out.append(
            _replace(
                spec,
                base_rate=BaseRate(
                    fires_on=rate.fires_on,
                    corpus_size=rate.corpus_size,
                    measured_at=rate.measured_at,
                    note=(
                        f"measured on corpus '{rate.corpus_label}' "
                        f"({rate.fires_on}/{rate.corpus_size} apps)"
                    ),
                ),
            )
        )
    return tuple(out)


def rates_to_map(measurement: CorpusMeasurement) -> dict[str, RuleRate]:
    """Measurement -> {rule_id: rate} for quick overlay application."""
    return {rate.rule_id: rate for rate in measurement.rates}


__all__ = [
    "aggregate",
    "apply_overlay",
    "flagged_liars",
    "rates_to_map",
]
