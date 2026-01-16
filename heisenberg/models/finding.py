"""Finding dataclasses (models/finding.py).

Schema (matches the blueprint):

    {
      "id": "HBS-2026-0042",
      "rule": "MASVS-CRYPTO-1/weak-cipher-des",
      "title": "DES/ECB used for local data encryption",
      "tier_contribution": 3,
      "confidence": "high",
      "base_rate": {"fires_on": 0, "corpus_size": 201},
      "evidence": {...},
      "taint_path": null,
      "verified": true,
      "verified_at": "...",
      "masvs": ["MASVS-CRYPTO-1"],
      "m1_m10": ["M10"],
      "remediation": "...",
      "limits": "..."
    }

base_rate policy: ``None`` means "not yet measured" - a number is never
invented. A rule with ``fires_on > 0`` may NEVER raise the Evidence Tier
(enforced by tests/test_tier_law.py).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from heisenberg.models.evidence import Evidence
from heisenberg.models.options import Severity


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class BaseRate:
    """Measured false-positive rate of a rule over a legitimate corpus.

    fires_on / corpus_size = fraction of *legitimate* apps where the rule
    fired. Zero means "never fired on a clean corpus". ``None`` on the
    finding means "not measured yet".
    """

    fires_on: int = 0
    corpus_size: int = 0
    measured_at: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class Finding:
    id: str
    rule: str
    title: str
    severity: Severity = Severity.NONE
    tier_contribution: int = 1
    confidence: Confidence = Confidence.MEDIUM
    base_rate: BaseRate | None = None
    evidence: Evidence | None = None
    taint_path: tuple[str, ...] = ()
    verified: bool = False
    verified_at: str | None = None
    suppressed: bool = False
    suppression_reason: str | None = None
    masvs: tuple[str, ...] = ()
    m1_m10: tuple[str, ...] = ()
    remediation: str | None = None
    limits: str | None = None
