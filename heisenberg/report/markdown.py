"""Markdown renderer (report/markdown.py).

Deterministic GitHub-flavoured Markdown: tier verdict, findings table with
verified/base-rate columns, ledger table, limits.
"""

from __future__ import annotations

from heisenberg.models.result import TIER_LABELS, ScanResult, Tier


def _esc(value: object) -> str:
    return str(value).replace("|", "\\|")


def render(result: ScanResult) -> str:
    lines: list[str] = []
    tier: Tier = result.tier
    lines.append("# Heisenberg scan report")
    lines.append("")
    lines.append(f"- **Target**: `{result.path}`")
    if result.sha256:
        lines.append(f"- **sha256**: `{result.sha256}`")
    if result.container is not None:
        lines.append(f"- **Container**: {result.container.kind} ({result.container.size_bytes} bytes)")
    if result.package_name:
        lines.append(f"- **Package**: `{result.package_name}` (version {result.version_name or '?'}, code {result.version_code or '?'})")
    if result.signer is not None:
        lines.append(f"- **Signer**: {result.signer.scheme}"
                     + (f" - {_esc(result.signer.cert_subject)}" if result.signer.cert_subject else "")
                     + (f" - reference key `{result.signer.reference_key}`" if result.signer.reference_key else ""))
    lines.append(f"- **Evidence Tier**: {tier.value} - {TIER_LABELS.get(tier, 'unknown')}")
    lines.append(f"- **Tier reason**: {result.tier_reason}")
    lines.append("")

    lines.append("## Findings")
    if not result.findings:
        lines.append("_None. Nothing established._")
    else:
        lines.append("")
        lines.append("| id | rule | title | sev | verified | base-rate |")
        lines.append("|---|---|---|---|---|---|")
        for finding in result.findings:
            if finding.suppressed:
                continue
            base_rate = finding.base_rate
            if base_rate is None:
                rate = "not measured"
            else:
                rate = f"{base_rate.fires_on}/{base_rate.corpus_size} legit apps"
            lines.append(
                f"| {finding.id} | {finding.rule} | {_esc(finding.title)} "
                f"| {finding.severity.value} | {str(finding.verified).lower()} | {rate} |"
            )
    lines.append("")

    if result.permissions:
        lines.append("## Permissions")
        lines.append("")
        lines.append("| permission | level | usage observed |")
        lines.append("|---|---|---|")
        for perm in result.permissions:
            used = "used" if perm.used else "not observed"
            lines.append(f"| `{perm.name}` | {perm.protection_level or '-'} | {used} |")
        lines.append("")

    if result.components:
        lines.append("## Components")
        lines.append("")
        lines.append("| component | kind | exported | reason | actions |")
        lines.append("|---|---|---|---|---|")
        for comp in result.components:
            lines.append(
                f"| `{comp.name}` | {comp.kind} | {'exported' if comp.exported else '-'} "
                f"| {comp.export_reason or '-'} | {', '.join(comp.intent_actions) or '-'} |"
            )
        lines.append("")

    if result.endpoints:
        lines.append("## Endpoints")
        lines.append("")
        for endpoint in result.endpoints:
            lines.append(f"- `{endpoint.raw}`")
        lines.append("")

    if result.secrets:
        lines.append("## Secrets (redacted by design)")
        lines.append("")
        lines.append("| type | fingerprint | preview |")
        lines.append("|---|---|---|")
        for secret in result.secrets:
            lines.append(f"| {secret.type} | `{secret.fingerprint}` | {secret.preview or '-'} |")
        lines.append("")

    if result.sdks:
        lines.append("## SDK inventory")
        lines.append("")
        lines.append("| sdk | kind | tracker |")
        lines.append("|---|---|---|")
        for sdk in result.sdks:
            lines.append(f"| {sdk.name} | {sdk.kind or '-'} | {'tracker' if sdk.tracker else '-'} |")
        lines.append("")

    if result.masvs and result.masvs.controls:
        lines.append("## MASVS audit")
        lines.append("")
        lines.append("| control | status | note |")
        lines.append("|---|---|---|")
        for control in result.masvs.controls:
            lines.append(f"| {control.control_id} | {control.status} | {control.note or '-'} |")
        lines.append("")

    lines.append("## Coverage ledger")
    lines.append("")
    lines.append("| capability | status | reason |")
    lines.append("|---|---|---|")
    for entry in result.ledger.entries:
        reason = entry.reason or "-"
        lines.append(f"| {entry.capability} | {entry.status} | {reason} |")
    lines.append("")

    lines.append("## Limits")
    for limit in result.limits:
        lines.append(f"- {limit}")
    lines.append("")
    return "\n".join(lines)
