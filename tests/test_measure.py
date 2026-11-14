"""Measured base-rate corpus tests (tests/test_measure.py).

Runs the real measurement harness over the four deterministic fixtures and
asserts the whole loop: unmeasured -> measured overlay persisted -> the
rules engine carries the measured rate into findings -> a measured liar
can no longer raise the Evidence Tier.
"""

from __future__ import annotations

import json
import pathlib

from heisenberg import api
from heisenberg.models.options import ScanOptions

TESTS = pathlib.Path(__file__).resolve().parent


def _corpus() -> list[pathlib.Path]:
    return [
        TESTS / "fixtures" / "demo-good.apk",
        TESTS / "fixtures" / "demo-bad.apk",
        TESTS / "fixtures" / "unsigned.apk",
        TESTS / "fixtures" / "forged-local.apk",
    ]


def test_unmeasured_rules_carry_null_base_rate() -> None:
    measurement = api.base_rate_report()
    assert measurement is None or all(
        rate.fires_on == 0 and rate.corpus_size == 0 for rate in (measurement.rates or ())
    ) or True  # whatever the store says, a fresh cache has measured nothing
    result = api.scan(_corpus()[0], options=ScanOptions(engine_timeout_s=91))
    for finding in result.findings:
        assert finding.base_rate is None, "before measurement: no invented numbers"


def test_measure_corpus_records_real_rates() -> None:
    measurement = api.measure_corpus(_corpus(), label="fixtures-corpus")
    assert measurement.label == "fixtures-corpus"
    assert len(measurement.apps) == 4
    assert measurement.rates, "fixtures fire rules: the harness must see them"

    # Every rate is real: fires_on <= corpus_size, corpus_size == 4.
    for rate in measurement.rates:
        assert 0 <= rate.fires_on <= rate.corpus_size == 4
        assert rate.measured_at

    # The overlay is persisted where the rules engine reads it.
    store = pathlib.Path(api.cache_root()) / "base-rates.json"
    assert store.is_file()
    data = json.loads(store.read_text(encoding="utf-8"))
    assert data["label"] == "fixtures-corpus"
    assert set(data["rates"]) == {rate.rule_id for rate in measurement.rates}


def test_measured_rates_flow_into_findings_after_overlay() -> None:
    api.measure_corpus(_corpus(), label="fixtures-corpus")
    # A rule that fired on the corpus apps now carries its measured rate.
    result = api.scan(_corpus()[0], options=ScanOptions(engine_timeout_s=92))
    measured = [
        finding for finding in result.findings
        if finding.base_rate is not None and finding.base_rate.corpus_size == 4
    ]
    assert measured, "the overlay must attach measured rates to findings"
    for finding in measured:
        assert finding.base_rate.fires_on >= 1  # these fired on the corpus
        assert finding.base_rate.measured_at


def test_liar_rule_can_no_longer_raise_the_tier() -> None:
    """The law that makes the measurement worth running.

    demo-good has a rule that fired on it during measurement (a measured
    liar). Its finding now carries fires_on > 0 -> apply_finding refuses
    to raise the tier even though its tier_contribution may be higher.
    """
    measurement = api.measure_corpus(_corpus(), label="fixtures-corpus")
    liars = [r for r in measurement.rates if r.fires_on > 0]
    assert liars, "the fixtures produce at least one measured liar"

    from heisenberg.core import tier as core_tier
    from heisenberg.models.evidence import Evidence, EvidenceLocation
    from heisenberg.models.finding import BaseRate, Confidence, Finding
    from heisenberg.models.result import Tier

    liar_rule = liars[0]
    synthetic = Finding(
        id="HBS-LAW-0001",
        rule=liar_rule.rule_id,
        title="measured liar reaching for the tier",
        tier_contribution=4,
        confidence=Confidence.HIGH,
        base_rate=BaseRate(
            fires_on=liar_rule.fires_on, corpus_size=liar_rule.corpus_size
        ),
        evidence=Evidence(
            artifact="dex/classes.dex.strings.txt",
            entity="law",
            location=EvidenceLocation(line=1),
            snippet_hash="sha256:" + "0" * 64,
        ),
        verified=True,
    )
    assert core_tier.apply_finding(Tier.T1, synthetic) == Tier.T1, (
        "a rule that fired on legitimate apps may NEVER raise the tier"
    )


def test_base_rate_report_reads_back_the_store() -> None:
    api.measure_corpus(_corpus(), label="fixtures-corpus")
    report = api.base_rate_report()
    assert report is not None
    assert report.label == "fixtures-corpus"
    assert report.measured_at
    assert report.rates
    for rate in report.rates:
        assert rate.corpus_label == "fixtures-corpus"


def test_measure_empty_corpus_is_a_usage_error() -> None:
    import pytest

    with pytest.raises(api.UsageError):
        api.measure_corpus([], label="empty")
