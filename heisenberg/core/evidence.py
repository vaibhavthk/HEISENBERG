"""Evidence Chain + verifier (core/evidence.py).

The verifier is the trust anchor: ``verify()`` re-reads the artifact from
disk and re-hashes the cited line. A finding is only ``verified: true`` if
this function returned True for it - no other code path may set that flag.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from heisenberg.models.evidence import EvidenceChain, EvidenceRef
from heisenberg.models.finding import Finding


def snippet_hash(content: str) -> str:
    """sha256 over the exact cited snippet text."""
    return "sha256:" + hashlib.sha256(content.encode("utf-8")).hexdigest()


def verify(finding: Finding, artifact_root: Path) -> bool:
    """Re-read the artifact and re-hash the cited snippet.

    Returns False (never raises) when the artifact is missing, outside the
    root, or the hash does not match. Traversal out of the workspace is
    refused.
    """
    evidence = finding.evidence
    if evidence is None or not evidence.snippet_hash:
        return False

    artifact = (artifact_root / evidence.artifact).resolve()
    try:
        artifact.relative_to(artifact_root.resolve())
    except ValueError:
        return False  # attempted traversal out of the workspace

    if not artifact.is_file():
        return False

    try:
        text = artifact.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False

    lines = text.splitlines()
    location = evidence.location
    if location is None or location.line is None:
        # No line cited: hash the whole artifact.
        computed = snippet_hash(text)
    else:
        index = location.line - 1
        if index < 0 or index >= len(lines):
            return False
        computed = snippet_hash(lines[index])

    return computed == evidence.snippet_hash


def chain_for(finding: Finding, evidence_id: str, verified: bool, verified_at: str) -> EvidenceChain:
    """Build the stored chain entry for a finding's evidence."""
    evidence = finding.evidence
    return EvidenceChain(
        evidence_id=evidence_id,
        finding_id=finding.id,
        artifact=evidence.artifact if evidence else "",
        entity=evidence.entity if evidence else None,
        location=evidence.location if evidence else None,
        snippet_hash=evidence.snippet_hash if evidence else None,
        verified=verified,
        verified_at=verified_at,
    )


def child_refs(chain: EvidenceChain, child_ids: tuple[str, ...]) -> tuple[EvidenceRef, ...]:
    return tuple(EvidenceRef(evidence_id=cid, parent_id=chain.evidence_id) for cid in child_ids)
