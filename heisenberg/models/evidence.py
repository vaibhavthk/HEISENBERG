"""Evidence dataclasses (models/evidence.py).

Every finding must carry an ``Evidence`` object pointing at an artifact on
disk. ``verified`` may only become True when core/evidence.py re-read the
artifact and re-hashed the snippet (the Evidence Chain + verifier contract).
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class EvidenceLocation:
    """Where in the artifact the cited snippet lives (1-based line)."""

    line: int | None = None
    column: int | None = None
    offset: int | None = None


@dataclass(frozen=True)
class Evidence:
    """A single citation attached to a finding."""

    artifact: str  # path relative to the scan workspace (e.g. jadx/com/acme/Vault.java)
    entity: str  # fully-qualified class / method / symbol
    location: EvidenceLocation | None = None
    snippet_hash: str | None = None  # "sha256:<hex>" over the cited line content


@dataclass(frozen=True)
class EvidenceRef:
    """Paged pointer to evidence detail (summary-first MCP responses)."""

    evidence_id: str
    parent_id: str | None = None
    kind: str = "evidence"


@dataclass(frozen=True)
class EvidenceChain:
    """The chain stored by the facade; the verifier re-checks each link."""

    evidence_id: str
    artifact: str
    finding_id: str | None = None
    entity: str | None = None
    location: EvidenceLocation | None = None
    snippet_hash: str | None = None
    verified: bool = False
    verified_at: str | None = None
    children: tuple[EvidenceRef, ...] = ()


@dataclass(frozen=True)
class EvidencePayload:
    """What api.evidence() returns: paged evidence detail on demand."""

    evidence_id: str
    found: bool = False
    reason: str | None = None
    evidence: EvidenceChain | None = None
    sections: tuple[tuple[str, str], ...] = field(default=())  # (section, content)
    truncated: bool = False
    cursor: str | None = None
