"""CISA KEV catalogue (core/kev.py) - pure matching, no I/O.

The Known Exploited Vulnerabilities catalogue (CISA, public domain data)
marks CVEs with evidence of exploitation in the wild. Heisenberg treats
KEV as what it is - PRIORITISATION signal, not proof of harm:

  * a KEV match escalates the CVE finding's severity and its remediation
    urgency (the component is exploited in the wild somewhere);
  * a KEV match NEVER raises the Evidence Tier: KEV membership does not
    prove THIS app embeds the vulnerable code path (the user-supplied
    caveat from the CISAGov review, honoured verbatim).

Snapshot sources: the official CISA feed (blocked in some offline
networks) or the cisagov/kev-data GitHub mirror (identical JSON). The
loader accepts either - and any older/newer snapshot with the same shape.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,7})", re.IGNORECASE)


@dataclass(frozen=True)
class KevEntry:
    """One KEV record (the fields Heisenberg uses)."""

    cve: str
    vendor: str = ""
    product: str = ""
    date_added: str = ""
    due_date: str = ""
    ransomware_use: str = "Unknown"
    known_ransomware: bool = False
    required_action: str = ""
    vulnerability_name: str = ""


@dataclass(frozen=True)
class KevSnapshot:
    """A parsed KEV catalogue: {cve -> entry} + provenance."""

    entries: dict[str, KevEntry]
    catalog_version: str = ""
    date_released: str = ""
    count: int = 0
    source: str = ""

    def match(self, cve: str) -> KevEntry | None:
        """Exact (case-insensitive) CVE lookup."""
        return self.entries.get(cve.upper())

    def __len__(self) -> int:
        return len(self.entries)


def load(text: str, *, source: str = "") -> KevSnapshot:
    """Parse a KEV JSON document (official feed shape = kev-data mirror)."""
    import json

    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return KevSnapshot(entries={}, source=source)
    if not isinstance(data, dict):
        return KevSnapshot(entries={}, source=source)
    raw = data.get("vulnerabilities")
    if not isinstance(raw, list):
        return KevSnapshot(entries={}, source=source)

    entries: dict[str, KevEntry] = {}
    for item in raw:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or "").strip().upper()
        if not _CVE_RE.fullmatch(cve):
            continue
        ransomware = str(item.get("knownRansomwareCampaignUse") or "Unknown")
        entries[cve] = KevEntry(
            cve=cve,
            vendor=str(item.get("vendorProject") or ""),
            product=str(item.get("product") or ""),
            date_added=str(item.get("dateAdded") or ""),
            due_date=str(item.get("dueDate") or ""),
            ransomware_use=ransomware,
            known_ransomware=str(ransomware).lower() == "known",
            required_action=str(item.get("requiredAction") or ""),
            vulnerability_name=str(item.get("vulnerabilityName") or ""),
        )
    return KevSnapshot(
        entries=entries,
        catalog_version=str(data.get("catalogVersion") or ""),
        date_released=str(data.get("dateReleased") or ""),
        count=int(data.get("count") or len(entries)),
        source=source,
    )


def cve_in(text: str) -> str | None:
    """First CVE id inside any text (titles, dump lines)."""
    match = _CVE_RE.search(text or "")
    return match.group(1).upper() if match else None


def enrichment_note(entry: KevEntry) -> str:
    """The honest KEV caveat attached to enriched findings."""
    ransomware = (
        "ransomware campaigns use it"
        if entry.known_ransomware
        else f"ransomware use: {entry.ransomware_use}"
    )
    return (
        f"CISA KEV-listed since {entry.date_added} ({entry.vendor} {entry.product}; "
        f"{ransomware}; due {entry.due_date}). KEV marks the CVE exploited in the wild - "
        "it does not prove this app executes the vulnerable path."
    )


__all__ = ["KevEntry", "KevSnapshot", "cve_in", "enrichment_note", "load"]
