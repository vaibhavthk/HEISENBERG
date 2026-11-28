"""The Tier Law (tests/test_tier_law.py).

A rule whose base_rate.fires_on > 0 may NEVER raise the tier - enforced
here as a unit test over core/tier.py (the blueprint's anti-inflation law).
"""

from __future__ import annotations

from heisenberg.core import tier as tier_engine
from heisenberg.models.evidence import Evidence, EvidenceLocation
from heisenberg.models.finding import BaseRate, Confidence, Finding
from heisenberg.models.result import Tier


def _finding(**overrides) -> Finding:
    kwargs = dict(
        id="HBS-2026-0001",
        rule="MASVS-CRYPTO-1/weak-cipher-des",
        title="DES/ECB used for local data encryption",
        severity="high",
        tier_contribution=3,
        confidence=Confidence.HIGH,
        evidence=Evidence(
            artifact="jadx/com/acme/Vault.java",
            entity="com.acme.Vault.encrypt",
            location=EvidenceLocation(line=88),
            snippet_hash="sha256:" + "0" * 64,
        ),
        verified=True,
    )
    kwargs.update(overrides)
    return Finding(**kwargs)  # type: ignore[arg-type]


def test_rule_with_nonzero_base_rate_never_raises_tier() -> None:
    """THE law: measured-liar rules cannot manufacture severity."""
    finding = _finding(
        id="HBS-2026-0002",
        base_rate=BaseRate(fires_on=3, corpus_size=201),
        tier_contribution=3,
    )
    assert tier_engine.apply_finding(Tier.T1, finding) == Tier.T1
    # even from a higher tier it never lowers, and from T1 never raises
    assert tier_engine.apply_finding(Tier.T2, finding) == Tier.T2


def test_zero_fire_rule_raises_tier() -> None:
    finding = _finding(
        id="HBS-2026-0003",
        base_rate=BaseRate(fires_on=0, corpus_size=201),
        tier_contribution=3,
    )
    assert tier_engine.apply_finding(Tier.T1, finding) == Tier.T3


def test_unmeasured_rule_raises_tier() -> None:
    finding = _finding(id="HBS-2026-0004", base_rate=None, tier_contribution=4)
    assert tier_engine.apply_finding(Tier.T1, finding) == Tier.T4


def test_unverified_finding_cannot_reach_tier_3() -> None:
    """A claim that was not re-verified on disk cannot 'demonstrate'."""
    finding = _finding(id="HBS-2026-0005", verified=False, tier_contribution=3)
    assert tier_engine.apply_finding(Tier.T1, finding) == Tier.T2


def test_suppressed_finding_is_inert() -> None:
    finding = _finding(
        id="HBS-2026-0006",
        tier_contribution=4,
        base_rate=None,
        suppressed=True,
    )
    assert tier_engine.apply_finding(Tier.T1, finding) == Tier.T1


def test_evaluate_folds_max_and_reasons() -> None:
    low = _finding(id="HBS-2026-0007", tier_contribution=2, base_rate=None)
    high = _finding(id="HBS-2026-0008", tier_contribution=3, base_rate=None)
    tier, reason = tier_engine.evaluate((low, high))
    assert tier == Tier.T3
    assert reason


def test_floor_for_unreadable_sample() -> None:
    tier, reason = tier_engine.floor(False, "container could not be examined")
    assert tier == Tier.T0
    assert reason == "container could not be examined"
