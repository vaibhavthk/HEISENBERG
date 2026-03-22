"""CISA vulnrichment loader (core/vulnrichment.py) - pure, no I/O.

The cisagov/vulnrichment repository (CC0-1.0 data) stores enriched CVE
records (branch ``develop``, one JSON per CVE, the CNA/ADP container
shape): SSVC decision points, CVSS vectors, CWE sets and the "is this
exploited" enrichment that feed CISA's KEV pipeline.

Heisenberg uses it as an OPTIONAL offline enrichment for CVE findings
(grype's) via ``heisenberg vulnrichment import <checkout-dir>``:

  * the CLI walks the checkout, extracting per-CVE {ssvc decisions,
    cvss severity, cwe list, exploitation state} into the cache;
  * at scan time the facade attaches the record to matching CVE findings
    - as context for triage, never as tier evidence (an enriched CVE
    record still does not demonstrate THIS app's vulnerable code path).
"""

from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass(frozen=True)
class VulnrichmentRecord:
    """The fields Heisenberg uses from one enriched CVE record."""

    cve: str
    cvss_severity: str = ""
    cvss_score: str = ""
    cwes: tuple[str, ...] = ()
    ssvc_decisions: tuple[str, ...] = ()
    exploited: tuple[str, ...] = ()
    kev: tuple[str, ...] = ()

    def summary(self) -> str:
        parts = [f"CVSS {self.cvss_severity}"]
        if self.cvss_score:
            parts[0] += f" {self.cvss_score}"
        if self.cwes:
            parts.append("CWE " + ",".join(self.cwes[:3]))
        if self.ssvc_decisions:
            parts.append("SSVC " + ";".join(self.ssvc_decisions[:3]))
        if self.exploited:
            parts.append("exploitation " + ",".join(self.exploited))
        if self.kev:
            parts.append("KEV-flagged")
        return "; ".join(parts)


def parse_record(text: str) -> VulnrichmentRecord | None:
    """Parse one vulnrichment JSON document (cvelistV5 container shape)."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None

    meta = data.get("cveMetadata") or {}
    cve = str(
        (meta.get("cveId") if isinstance(meta, dict) else "") or data.get("cve") or ""
    ).upper()
    if not cve.startswith("CVE-"):
        return None

    cvss_severity = ""
    cvss_score = ""
    cwes: list[str] = []
    ssvc: list[str] = []
    exploited: list[str] = []
    kev: list[str] = []

    containers = data.get("containers") or {}
    if isinstance(containers, dict):
        for container_name in ("cna", "adp"):
            container = containers.get(container_name)
            if not isinstance(container, dict):
                continue
            for metric in _as_list(container.get("metrics")):
                if not isinstance(metric, dict):
                    continue
                cvss = metric.get("cvssV3_1") or metric.get("cvssV31") or metric.get("cvssV3_0")
                other = metric.get("other")
                if isinstance(cvss, dict):
                    cvss_severity = cvss_severity or str(cvss.get("baseSeverity") or "")
                    cvss_score = cvss_score or str(cvss.get("baseScore") or "")
                if isinstance(other, dict):
                    # SSVC decisions live under other / type=2 / content
                    content = other.get("content")
                    for block in _as_list(content):
                        if isinstance(block, dict):
                            if block.get("type") == "SSVC":
                                for option in _as_list(block.get("options")):
                                    for pair in _as_list(option):
                                        if isinstance(pair, list) and len(pair) >= 2:
                                            label = str(pair[1])
                                            if label not in ssvc:
                                                ssvc.append(label)
                            if str(block.get("type") or "").lower() == "kev":
                                kev.append("listed")

        cna = containers.get("cna") or {}
        if isinstance(cna, dict):
            for problem in _as_list(cna.get("problemTypes")):
                if not isinstance(problem, dict):
                    continue
                for description in _as_list(problem.get("descriptions")):
                    if isinstance(description, dict):
                        cwe = str(description.get("cweId") or "")
                        if cwe and cwe not in cwes:
                            cwes.append(cwe)
            # exploitation state (KEV feeding) sits under
            # adp[].metrics[].other[].content
        for container in _as_list(containers.get("adp")):
            if not isinstance(container, dict):
                continue
            for metric in _as_list(container.get("metrics")):
                if not isinstance(metric, dict):
                    continue
                other = metric.get("other")
                if not isinstance(other, dict):
                    continue
                for block in _as_list(other.get("content")):
                    if not isinstance(block, dict):
                        continue
                    if block.get("type") == "SSVC":
                        continue
                    if str(block.get("type") or "").lower() in ("kev", "known exploited"):
                        if "listed" not in kev:
                            kev.append("listed")
                    exploitation = block.get("exploitation") or block.get("state")
                    if exploitation:
                        value = str(exploitation)
                        if value not in exploited:
                            exploited.append(value)

    return VulnrichmentRecord(
        cve=cve,
        cvss_severity=cvss_severity,
        cvss_score=cvss_score,
        cwes=tuple(cwes),
        ssvc_decisions=tuple(ssvc),
        exploited=tuple(exploited),
        kev=tuple(kev),
    )


def _as_list(value: object) -> list:
    if isinstance(value, list):
        return value
    return []


def parse_index(text: str) -> dict[str, VulnrichmentRecord]:
    """Parse an imported index (the persisted cache form)."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return {}
    out: dict[str, VulnrichmentRecord] = {}
    for cve, entry in (data or {}).items():
        if not isinstance(entry, dict):
            continue
        out[str(cve).upper()] = VulnrichmentRecord(
            cve=str(cve).upper(),
            cvss_severity=str(entry.get("cvss_severity") or ""),
            cvss_score=str(entry.get("cvss_score") or ""),
            cwes=tuple(str(c) for c in _as_list(entry.get("cwes"))),
            ssvc_decisions=tuple(str(s) for s in _as_list(entry.get("ssvc_decisions"))),
            exploited=tuple(str(e) for e in _as_list(entry.get("exploited"))),
            kev=tuple(str(k) for k in _as_list(entry.get("kev"))),
        )
    return out


def to_index(records: dict[str, VulnrichmentRecord]) -> str:
    """Serialise records to the persisted cache form (stable order)."""
    payload = {
        cve: {
            "cvss_severity": r.cvss_severity,
            "cvss_score": r.cvss_score,
            "cwes": list(r.cwes),
            "ssvc_decisions": list(r.ssvc_decisions),
            "exploited": list(r.exploited),
            "kev": list(r.kev),
        }
        for cve, r in sorted(records.items())
    }
    return json.dumps(payload, indent=2, sort_keys=True)


__all__ = ["VulnrichmentRecord", "parse_index", "parse_record", "to_index"]
