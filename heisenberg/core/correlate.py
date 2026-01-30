"""Correlation (core/correlate.py) - dedupe, corroborate, decide.

Deterministic pipeline over all in-process + engine findings:
  1. dedupe (rule + entity + artifact + line + snippet hash);
  2. reassign stable content-hash ids (HBS-<digest10>) so a baseline
     recorded yesterday still matches the same finding today;
  3. sort (severity desc, then rule, then id) so renderers are stable.
"""

from __future__ import annotations

import dataclasses
import hashlib

from heisenberg.models.finding import Finding

_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}


def _stable_id(finding: Finding) -> str:
    basis = "|".join(
        (
            finding.rule,
            finding.evidence.artifact if finding.evidence else "",
            finding.evidence.entity if finding.evidence else "",
            str(finding.evidence.location.line) if finding.evidence and finding.evidence.location else "-",
            finding.evidence.snippet_hash or "",
        )
    )
    return "HBS-" + hashlib.sha256(basis.encode()).hexdigest()[:10].upper()


def dedupe(findings: tuple[Finding, ...] | list[Finding]) -> tuple[Finding, ...]:
    """Deterministic dedupe by (rule, entity, artifact, line, snippet hash)."""
    seen: set[tuple[str, str, str, int | None, str | None]] = set()
    out: list[Finding] = []
    for finding in findings:
        evidence = finding.evidence
        key = (
            finding.rule,
            evidence.entity if evidence else "",
            evidence.artifact if evidence else "",
            evidence.location.line if (evidence and evidence.location) else None,
            evidence.snippet_hash if evidence else None,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return tuple(out)


def finalise(findings: tuple[Finding, ...] | list[Finding]) -> tuple[Finding, ...]:
    """Dedupe -> stable ids -> stable ordering. The api calls this last."""
    unique = dedupe(findings)
    renumbered = tuple(dataclasses.replace(f, id=_stable_id(f)) for f in unique)
    return tuple(
        sorted(
            renumbered,
            key=lambda f: (
                _ORDER.get(f.severity.value if hasattr(f.severity, "value") else str(f.severity), 9),
                f.rule,
                f.id,
            ),
        )
    )
