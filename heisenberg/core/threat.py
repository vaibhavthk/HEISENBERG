"""Threat model from entry points (core/threat.py) - pure, in-process.

The APKHunt entry-graph idea: exported components are the attack surface;
each gets a STRIDE-style annotation. The entry graph (nodes + edges) is
built here and rendered by report/html as an inline SVG (offline).
"""

from __future__ import annotations

from dataclasses import dataclass

from heisenberg.core.evidence import snippet_hash
from heisenberg.models.component import Component
from heisenberg.models.evidence import Evidence, EvidenceLocation
from heisenberg.models.finding import Confidence, Finding, Severity
from heisenberg.models.result import EntryGraph, GraphEdge, GraphNode

DUMP_ARTIFACT = "threat/threat.dump.txt"

_EXPORT_RISK_ACTIONS = {
    "android.provider.Telephony.SMS_RECEIVED": "SMS interception surface",
    "android.intent.action.BOOT_COMPLETED": "boot persistence surface",
    "android.intent.action.PACKAGE_ADDED": "package-install watcher surface",
    "android.intent.action.SCREEN_OFF": "screen-state watcher surface",
}


@dataclass(frozen=True)
class ThreatResult:
    findings: tuple[Finding, ...]
    entry_graph: EntryGraph
    dump_lines: tuple[str, ...]


def analyse(
    components: tuple[Component, ...],
    package_name: str | None,
    debuggable: bool | None,
    allow_backup: bool | None,
    manifest_dump_index: dict[str, int] | None = None,
) -> ThreatResult:
    """Annotate the exported attack surface with STRIDE-style risks."""
    lines: list[str] = []
    findings: list[Finding] = []
    attr_index = manifest_dump_index or {}

    def note(text: str) -> int:
        lines.append(text)
        return len(lines)

    def evidence_for(component: Component, text: str) -> Evidence:
        key = f"component:{component.name}"
        line = attr_index.get(key)
        snippet = text
        return Evidence(
            artifact="axml/AndroidManifest.dump.txt",
            entity=component.name,
            location=EvidenceLocation(line=line),
            snippet_hash=snippet_hash(snippet),
        )

    nodes: list[GraphNode] = [GraphNode(node_id="manifest", label=package_name or "manifest", kind="manifest")]
    edges: list[GraphEdge] = []

    exported = [c for c in components if c.exported]
    note(f"entry-points: {len(exported)} exported of {len(components)} components")

    for comp in exported:
        risk = _risk_note(comp)
        label = (comp.name.rsplit(".", 1)[-1] if "." in comp.name else comp.name) + f" ({comp.kind})"
        nodes.append(GraphNode(node_id=comp.name, label=label, kind=comp.kind, risk=risk, detail=comp.permission))
        edges.append(GraphEdge(source="manifest", target=comp.name, label="exported"))

        line = note(f"exported {comp.kind} {comp.name} reason={comp.export_reason} permission={comp.permission or 'none'}")
        if comp.kind == "provider" and not comp.permission:
            findings.append(
                Finding(
                    id=f"HBS-THREAT-{len(findings) + 1:03d}",
                    rule="HBS-THREAT-EXPORTED-PROVIDER",
                    title=f"Content provider '{comp.name}' is exported without a permission guard",
                    severity=Severity.HIGH,
                    tier_contribution=2,
                    confidence=Confidence.MEDIUM,
                    evidence=Evidence(
                        artifact=DUMP_ARTIFACT,
                        entity=comp.name,
                        location=EvidenceLocation(line=line),
                        snippet_hash=snippet_hash(lines[line - 1]),
                    ),
                    masvs=("MASVS-PLATFORM-1",),
                    m1_m10=("M3",),
                    remediation="Require a signature-level permission, or export=false with grantUriPermissions.",
                    limits="URI grant paths are not enumerated in-process",
                )
            )
        if comp.kind == "receiver":
            for action in comp.intent_actions:
                if action in _EXPORT_RISK_ACTIONS:
                    findings.append(
                        Finding(
                            id=f"HBS-THREAT-{len(findings) + 1:03d}",
                            rule="HBS-THREAT-HIGH-VALUE-RECEIVER",
                            title=f"Exported receiver '{comp.name}' listens for {action.rsplit('.', 1)[-1]}",
                            severity=Severity.MEDIUM,
                            tier_contribution=2,
                            confidence=Confidence.MEDIUM,
                            evidence=Evidence(
                                artifact=DUMP_ARTIFACT,
                                entity=comp.name,
                                location=EvidenceLocation(line=line),
                                snippet_hash=snippet_hash(lines[line - 1]),
                            ),
                            masvs=("MASVS-PLATFORM-1",),
                            m1_m10=("M3",),
                            remediation="Restrict the receiver with android:permission or register it dynamically.",
                            limits="manifest-only: dynamic receivers are invisible to this check",
                        )
                    )
        for action in comp.intent_actions:
            edges.append(GraphEdge(source=f"intent:{action.rsplit('.', 1)[-1]}", target=comp.name, label="intent-filter"))
        for link in comp.deep_links:
            edges.append(GraphEdge(source=f"link:{link}", target=comp.name, label="deep-link"))

    if debuggable:
        line = note("debuggable: true")
        findings.append(
            Finding(
                id=f"HBS-THREAT-{len(findings) + 1:03d}",
                rule="HBS-THREAT-DEBUGGABLE",
                title="Application is debuggable in release configuration",
                severity=Severity.MEDIUM,
                tier_contribution=2,
                confidence=Confidence.HIGH,
                evidence=Evidence(
                    artifact=DUMP_ARTIFACT,
                    entity="application",
                    location=EvidenceLocation(line=line),
                    snippet_hash=snippet_hash(lines[line - 1]),
                ),
                masvs=(),
                m1_m10=("M8",),
                remediation="Set android:debuggable=false (or remove the flag) in the release build type.",
                limits="manifest flag only; debug behaviour may be runtime-controlled",
            )
        )
    if allow_backup:
        line = note("allowBackup: true")
        findings.append(
            Finding(
                id=f"HBS-THREAT-{len(findings) + 1:03d}",
                rule="HBS-THREAT-ALLOWBACKUP",
                title="Application data is included in cloud/system backups",
                severity=Severity.LOW,
                tier_contribution=1,
                confidence=Confidence.HIGH,
                evidence=Evidence(
                    artifact=DUMP_ARTIFACT,
                    entity="application",
                    location=EvidenceLocation(line=line),
                    snippet_hash=snippet_hash(lines[line - 1]),
                ),
                masvs=("MASVS-STORAGE-2",),
                m1_m10=("M9",),
                remediation="Set android:allowBackup=false or exclude sensitive files via backup rules.",
                limits="flag only: actual backup rules may still exclude sensitive files",
            )
        )

    graph = EntryGraph(nodes=tuple(nodes), edges=tuple(edges))
    return ThreatResult(findings=tuple(findings), entry_graph=graph, dump_lines=tuple(lines))


def _risk_note(component: Component) -> str | None:
    if component.permission:
        return f"guarded by {component.permission.rsplit('.', 1)[-1]}"
    if component.kind == "provider":
        return "unguarded provider"
    if component.kind == "receiver":
        return "world-readable receiver"
    return None


__all__ = ["DUMP_ARTIFACT", "ThreatResult", "analyse"]
