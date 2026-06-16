"""SARIF 2.1.0 renderer (report/sarif.py) - fully implemented.

Emit spec-shaped SARIF: ``$schema``, ``version``, ``runs[].tool.driver``
with rule metadata, and one ``results[]`` entry per finding carrying
``ruleId``, ``level``, message, physical location and the honesty
properties (tier contribution, verified, base rate, masvs, m1-m10).
GitHub Code Scanning consumes this shape directly.
"""

from __future__ import annotations

import json

from heisenberg import __version__
from heisenberg.models.result import ScanResult, Tier
from heisenberg.report.jsonr import to_dict

_LEVEL_BY_TIER: dict[Tier, str] = {
    Tier.T0: "note",
    Tier.T1: "none",
    Tier.T2: "warning",
    Tier.T3: "error",
    Tier.T4: "error",
}


def _rule_descriptor(finding) -> dict:
    return {
        "id": finding.rule,
        "name": finding.title,
        "properties": {
            "finding-id": finding.id,
            "tier-contribution": finding.tier_contribution,
            "base-rate": to_dict(finding.base_rate),
            "masvs": list(finding.masvs),
            "m1-m10": list(finding.m1_m10),
        },
    }


def render(result: ScanResult) -> str:
    _LEVEL_BY_SEVERITY = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "none": "note"}
    seen_rules: set[str] = set()
    driver_rules = []
    for finding in result.findings:
        if finding.suppressed or finding.rule in seen_rules:
            continue
        seen_rules.add(finding.rule)
        driver_rules.append(_rule_descriptor(finding))
    sarif_results = []
    for finding in result.findings:
        if finding.suppressed:
            continue
        severity_value = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        entry: dict = {
            "ruleId": finding.rule,
            "level": _LEVEL_BY_SEVERITY.get(severity_value, "warning"),
            "message": {"text": finding.title},
            "properties": {
                "finding-id": finding.id,
                "severity": severity_value,
                "verified": finding.verified,
                "base-rate": to_dict(finding.base_rate),
                "tier-contribution": finding.tier_contribution,
                "confidence": finding.confidence.value,
                "masvs": list(finding.masvs),
                "m1-m10": list(finding.m1_m10),
                "limits": finding.limits,
            },
        }
        evidence = finding.evidence
        if evidence is not None:
            location: dict = {
                "artifactLocation": {"uri": evidence.artifact},
            }
            if evidence.location is not None and evidence.location.line is not None:
                location["region"] = {"startLine": evidence.location.line}
            entry["locations"] = [{"physicalLocation": location}]
        sarif_results.append(entry)

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "heisenberg",
                        "version": __version__,
                        "informationUri": "https://github.com/example/heisenberg-apk",
                        "rules": driver_rules,
                    }
                },
                "properties": {
                    "tier": result.tier.value,
                    "tier-reason": result.tier_reason,
                    "verified-level": _LEVEL_BY_TIER[result.tier],
                    "package-name": result.package_name,
                    "sha256": result.sha256,
                    "signer-scheme": result.signer.scheme if result.signer else None,
                    "signer-reference-key": result.signer.reference_key if result.signer else None,
                    "ledger-gaps": [
                        entry.capability
                        for entry in result.ledger.entries
                        if entry.status != "covered"
                    ],
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)
