"""Evidence Tier engine (core/tier.py) - the laws of the verdict.

Tier ladder: 4 known harmful, 3 demonstrated, 2 evasion, 1 nothing
established, 0 could not examine.

LAWS implemented here (unit-tested in tests/test_tier_law.py):

  1. A rule whose ``base_rate.fires_on > 0`` may NEVER raise the tier -
     measured false positives cannot manufacture severity.
  2. An unverified finding (verified=False) may never raise the tier above
     2: a claim that was not re-checked on disk cannot demonstrate
     behaviour.
"""

from __future__ import annotations

from heisenberg.models.finding import Finding
from heisenberg.models.result import Tier


def apply_finding(current: Tier, finding: Finding) -> Tier:
    """Fold one finding into the verdict tier. Never lowers it."""
    if finding.suppressed:
        return current

    base_rate = finding.base_rate
    if base_rate is not None and base_rate.fires_on > 0:
        # LAW 1: measured-lie rules never raise the tier.
        return current

    if not finding.verified and finding.tier_contribution > 2:
        # LAW 2: unverified claims cap at "built to evade" (2), never
        # "demonstrated" (3) or "known harmful" (4).
        target = min(finding.tier_contribution, 2)
        return Tier(max(current.value, target))

    return Tier(max(current.value, finding.tier_contribution))


def evaluate(
    findings: tuple[Finding, ...] | list[Finding],
    base: Tier = Tier.T1,
) -> tuple[Tier, str]:
    """Evaluate the verdict tier over a set of findings."""
    tier = base
    for finding in findings:
        tier = apply_finding(tier, finding)
    if tier == Tier.T1 and not findings:
        reason = "nothing established: no capability produced findings"
    elif tier == Tier.T1:
        reason = "nothing established: findings exist but none could raise the tier"
    else:
        reason = f"tier {tier.value} reached through verified findings"
    return tier, reason


def floor(examined: bool, reason: str = "could not be examined") -> tuple[Tier, str]:
    """Tier 0 shortcut for unreadable samples."""
    if examined:
        return Tier.T1, ""
    return Tier.T0, reason
