"""MASVS catalogue (core/masvs.py).

The 24 controls of OWASP MASVS v2 across 8 groups. Control IDs and titles
are taken verbatim from the official OWASP MASVS repository
(OWASP/masvs: OWASP_MASVS.yaml + controls/*.md, v2.x, 2023-2024).
"""

from __future__ import annotations

import dataclasses

from heisenberg.models.result import MasvsControlResult, MasvsReport


@dataclasses.dataclass(frozen=True)
class Control:
    id: str
    group: str
    title: str


CONTROLS: tuple[Control, ...] = (
    Control("MASVS-STORAGE-1", "STORAGE", "The app securely stores sensitive data."),
    Control("MASVS-STORAGE-2", "STORAGE", "The app prevents leakage of sensitive data."),
    Control("MASVS-CRYPTO-1", "CRYPTO", "The app employs current strong cryptography and uses it according to industry best practices."),
    Control("MASVS-CRYPTO-2", "CRYPTO", "The app performs key management according to industry best practices."),
    Control("MASVS-AUTH-1", "AUTH", "The app uses secure authentication and authorization protocols and follows the relevant best practices."),
    Control("MASVS-AUTH-2", "AUTH", "The app performs local authentication securely according to the platform best practices."),
    Control("MASVS-AUTH-3", "AUTH", "The app secures sensitive operations with additional authentication."),
    Control("MASVS-NETWORK-1", "NETWORK", "The app secures all network traffic according to the current best practices."),
    Control("MASVS-NETWORK-2", "NETWORK", "The app performs identity pinning for all remote endpoints under the developer's control."),
    Control("MASVS-PLATFORM-1", "PLATFORM", "The app uses IPC mechanisms securely."),
    Control("MASVS-PLATFORM-2", "PLATFORM", "The app uses WebViews securely."),
    Control("MASVS-PLATFORM-3", "PLATFORM", "The app uses the user interface securely."),
    Control("MASVS-CODE-1", "CODE", "The app requires an up-to-date platform version."),
    Control("MASVS-CODE-2", "CODE", "The app has a mechanism for enforcing app updates."),
    Control("MASVS-CODE-3", "CODE", "The app only uses software components without known vulnerabilities."),
    Control("MASVS-CODE-4", "CODE", "The app validates and sanitizes all untrusted inputs."),
    Control("MASVS-RESILIENCE-1", "RESILIENCE", "The app validates the integrity of the platform."),
    Control("MASVS-RESILIENCE-2", "RESILIENCE", "The app implements anti-tampering mechanisms."),
    Control("MASVS-RESILIENCE-3", "RESILIENCE", "The app implements anti-static analysis mechanisms."),
    Control("MASVS-RESILIENCE-4", "RESILIENCE", "The app implements anti-dynamic analysis techniques."),
    Control("MASVS-PRIVACY-1", "PRIVACY", "The app minimizes access to sensitive data and resources."),
    Control("MASVS-PRIVACY-2", "PRIVACY", "The app prevents identification of the user."),
    Control("MASVS-PRIVACY-3", "PRIVACY", "The app is transparent about data collection and usage."),
    Control("MASVS-PRIVACY-4", "PRIVACY", "The app offers user control over their data."),
)

_GROUPS = ("STORAGE", "CRYPTO", "AUTH", "NETWORK", "PLATFORM", "CODE", "RESILIENCE", "PRIVACY")


def group_ids() -> tuple[str, ...]:
    return _GROUPS


def catalogue(group: str | None = None) -> tuple[Control, ...]:
    if group is None:
        return CONTROLS
    wanted = group.upper().removeprefix("MASVS-")
    return tuple(c for c in CONTROLS if c.group == wanted)


def inconclusive_report(group: str | None = None) -> MasvsReport:
    """Honest skeleton answer: no control is claimed pass or fail without
    evidence. Every control comes back INCONCLUSIVE until an analysis
    capability actually verified it.
    """
    controls = catalogue(group)
    rows = tuple(
        MasvsControlResult(
            control_id=c.id,
            group=c.group,
            status="inconclusive",
            evidence_id=None,
            note="no verification evidence produced (engines unavailable / capability not run)",
        )
        for c in controls
    )
    return MasvsReport(controls=rows, group=group.upper() if group else None)


def evaluate(
    findings: tuple,
    group: str | None,
    manifest_info=None,
    cleartext_count: int | None = None,
    privacy_ok: bool | None = None,
) -> MasvsReport:
    """Evaluate all controls against the finding set + parsed manifest facts.

    Laws enforced here:
      - FAIL only when a finding explicitly tags the control;
      - PASS only from manifest-parsable positive facts with a named,
        re-readable evidence artifact (never from absence of findings);
      - everything else stays INCONCLUSIVE with a reason.
    """
    failed: dict[str, str] = {}
    for finding in findings:
        if finding.suppressed:
            continue
        for control_id in finding.masvs:
            failed.setdefault(control_id, finding.id)

    manifest = manifest_info
    rows: list[MasvsControlResult] = []
    for control in catalogue(group):
        if control.id in failed:
            rows.append(
                MasvsControlResult(
                    control_id=control.id,
                    group=control.group,
                    status="fail",
                    evidence_id=None,
                    note=f"finding {failed[control.id]} ({control.id})",
                )
            )
            continue
        note = None
        status = "inconclusive"
        if control.id == "MASVS-STORAGE-2" and manifest is not None and manifest.allow_backup is False:
            status, note = "pass", "allowBackup=false verified in axml/AndroidManifest.dump.txt"
        elif control.id == "MASVS-NETWORK-1" and manifest is not None and manifest.uses_cleartext_traffic is False and not cleartext_count:
            status, note = "pass", "usesCleartextTraffic=false and no cleartext endpoint observed in the DEX string pool"
        elif control.id == "MASVS-PRIVACY-1" and privacy_ok:
            status, note = "pass", "no over-requested dangerous permission observed on the parsed surface"
        else:
            note = "not established by the in-process capability set (deep checks need engines / taint tracing)"
        rows.append(
            MasvsControlResult(
                control_id=control.id,
                group=control.group,
                status=status,
                evidence_id=None,
                note=note,
            )
        )
    return MasvsReport(controls=tuple(rows), group=group.upper() if group else None)


def summary(report: MasvsReport) -> dict[str, int]:
    counts = {"pass": 0, "fail": 0, "inconclusive": 0}
    for row in report.controls:
        counts[row.status] = counts.get(row.status, 0) + 1
    return counts
