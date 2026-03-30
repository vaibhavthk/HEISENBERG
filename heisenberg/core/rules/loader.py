"""YAML rule spec loader (core/rules/loader.py).

Rule files live in ``data/rules/*.yaml`` (PyYAML, MIT-licensed). Each
spec is plain data: the loader never compiles expressions and never
evaluates anything. Loading happens lazily (only when rules run) so the
core stays importable with zero third-party dependencies.
"""

from __future__ import annotations

import importlib.util
from dataclasses import dataclass
from pathlib import Path

from heisenberg.models.finding import BaseRate


@dataclass(frozen=True)
class RuleSpec:
    id: str
    title: str
    severity: str  # none|low|medium|high|critical
    match: dict  # {kind, pattern, scope?}
    masvs: tuple[str, ...] = ()
    m1_m10: tuple[str, ...] = ()
    tier_contribution: int = 1
    confidence: str = "medium"
    remediation: str | None = None
    limits: str | None = None
    base_rate: BaseRate | None = None


class RuleLoadError(ValueError):
    pass


def _yaml_available() -> bool:
    return importlib.util.find_spec("yaml") is not None


def _load_yaml(path: Path) -> object:
    if not _yaml_available():
        raise RuleLoadError("PyYAML is required for the rules engine (pip install pyyaml)")
    import yaml  # lazy: only imported when rules actually run

    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise RuleLoadError(f"{path.name}: invalid YAML ({exc})") from exc


def load_rules_dir(rules_dir: Path) -> tuple[RuleSpec, ...]:
    """Load every ``*.yaml`` rule spec from a directory."""
    specs: list[RuleSpec] = []
    if not rules_dir or not rules_dir.is_dir():
        return tuple(specs)
    for rule_file in sorted(rules_dir.glob("*.yaml")):
        raw = _load_yaml(rule_file)
        if not isinstance(raw, dict):
            continue
        for entry in raw.get("rules", [raw]):
            specs.append(_to_spec(entry, rule_file.name))
    return tuple(specs)


def _to_spec(entry: dict, source: str) -> RuleSpec:
    try:
        base = entry.get("base_rate")
        return RuleSpec(
            id=str(entry["id"]),
            title=str(entry.get("title", entry["id"])),
            severity=str(entry.get("severity", "medium")).lower(),
            match=dict(entry.get("match", {})),
            masvs=tuple(entry.get("masvs", ())),
            m1_m10=tuple(entry.get("m1_m10", ())),
            tier_contribution=int(entry.get("tier_contribution", 1)),
            confidence=str(entry.get("confidence", "medium")).lower(),
            remediation=entry.get("remediation"),
            limits=entry.get("limits"),
            base_rate=BaseRate(
                fires_on=int(base["fires_on"]),
                corpus_size=int(base["corpus_size"]),
                measured_at=base.get("measured_at"),
                note=base.get("note"),
            )
            if isinstance(base, dict) and base.get("fires_on") is not None
            else None,
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise RuleLoadError(f"{source}: malformed rule entry ({exc})") from exc


__all__ = ["RuleLoadError", "RuleSpec", "load_rules_dir"]
