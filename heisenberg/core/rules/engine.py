"""Rule evaluation engine (core/rules/engine.py).

YAML specs (via loader.py) evaluated against the extracted FACTS (DEX
string pool, method refs, manifest attrs). Matching is substring/regex on
immutable inputs - no execution of the sample, no network, no LLM. Every
fired rule produces a Finding carrying verifiable evidence into the
materialised dump artifacts.

match kinds:
  string:  pattern over the DEX string pool (regex, case-insensitive)
  method:  pattern over DEX method references
  type:    pattern over DEX type descriptors
  manifest-attr: {name, equals} over parsed manifest attributes
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from heisenberg.core.evidence import snippet_hash
from heisenberg.core.rules.loader import RuleSpec
from heisenberg.models.component import ManifestInfo
from heisenberg.models.evidence import Evidence, EvidenceLocation
from heisenberg.models.finding import Confidence, Finding, Severity

_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "none": Severity.NONE,
}
_CONFIDENCE = {
    "high": Confidence.HIGH,
    "medium": Confidence.MEDIUM,
    "low": Confidence.LOW,
    "inconclusive": Confidence.INCONCLUSIVE,
}


@dataclass(frozen=True)
class Facts:
    """The immutable fact base rules evaluate against."""

    strings: tuple[str, ...] = ()
    methods: tuple[str, ...] = ()
    types: tuple[str, ...] = ()
    manifest: ManifestInfo | None = None
    dex_ok: bool = False


def evaluate(specs: tuple[RuleSpec, ...], facts: Facts) -> tuple[Finding, ...]:
    """Evaluate every spec against the facts. One finding per rule max."""
    findings: list[Finding] = []
    for spec in specs:
        finding = _evaluate_one(spec, facts)
        if finding is not None:
            findings.append(finding)
    return tuple(findings)


def _evaluate_one(spec: RuleSpec, facts: Facts) -> Finding | None:
    kind = spec.match.get("kind", "string")
    pattern = str(spec.match.get("pattern", ""))
    if not pattern:
        return None

    if kind == "string" and facts.dex_ok:
        if spec.match.get("scope") == "all":
            hits = [i for i, s in enumerate(facts.strings) if _match(pattern, s)]
        else:
            hits = [i for i, s in enumerate(facts.strings) if _match(pattern, s)][:1]
        if not hits:
            return None
        index = hits[0]
        text = facts.strings[index]
        return _finding(spec, artifact="dex/classes.dex.strings.txt", entity=f"string[{index + 1}]", line=index + 1, snippet=text)

    if kind == "method" and facts.dex_ok:
        hits = [(i, m) for i, m in enumerate(facts.methods) if _match(pattern, m)]
        if not hits:
            return None
        index, hit = hits[0]
        line = len(facts.types) + index + 1  # refs dump: types first, then methods
        return _finding(spec, artifact="dex/classes.dex.refs.txt", entity=hit, line=line, snippet=hit)

    if kind == "type" and facts.dex_ok:
        hits = [(i, t) for i, t in enumerate(facts.types) if _match(pattern, t)]
        if not hits:
            return None
        index, hit = hits[0]
        return _finding(spec, artifact="dex/classes.dex.refs.txt", entity=hit, line=index + 1, snippet=hit)

    if kind == "manifest-attr" and facts.manifest is not None and facts.manifest.parse_status == "parsed":
        name = spec.match.get("name", "")
        expected = spec.match.get("equals")
        actual = getattr(facts.manifest, name, None)
        if actual is None or actual != expected:
            return None
        return _finding(spec, artifact="axml/AndroidManifest.dump.txt", entity=f"manifest.{name}", line=1, snippet=f"{name}={actual}")

    return None


def _match(pattern: str, text: str) -> bool:
    try:
        return re.search(pattern, text, re.IGNORECASE) is not None
    except re.error:
        return pattern.lower() in text.lower()


def _finding(spec: RuleSpec, artifact: str, entity: str, line: int, snippet: str) -> Finding:
    return Finding(
        id=f"HBS-RULE-{spec.id}",
        rule=spec.id,
        title=spec.title,
        severity=_SEVERITY.get(spec.severity, Severity.MEDIUM),
        tier_contribution=spec.tier_contribution,
        confidence=_CONFIDENCE.get(spec.confidence, Confidence.MEDIUM),
        base_rate=spec.base_rate,
        evidence=Evidence(
            artifact=artifact,
            entity=entity,
            location=EvidenceLocation(line=line),
            snippet_hash=snippet_hash(snippet),
        ),
        masvs=spec.masvs,
        m1_m10=spec.m1_m10,
        remediation=spec.remediation,
        limits=spec.limits,
    )


def rules_dir_default() -> Path:
    """Shipped starter ruleset (data/rules next to the package)."""
    return Path(__file__).resolve().parent.parent.parent / "data" / "rules"


__all__ = ["Facts", "evaluate", "rules_dir_default"]
