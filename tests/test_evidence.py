"""Evidence verifier (tests/test_evidence.py) - the trust anchor.

verify() re-reads the artifact and re-hashes the cited line; tampering
must flip verified to False. No other code path may set verified=True.
"""

from __future__ import annotations

from heisenberg.core import evidence as core_evidence
from heisenberg.models.evidence import Evidence, EvidenceLocation
from heisenberg.models.finding import Finding

_LINE = 'Cipher.getInstance("AES/GCM/NoPadding")'


def _make(tmp_path, content: str) -> Finding:
    artifact = tmp_path / "Vault.java"
    artifact.write_text("package com.acme;\n" + _LINE + "\n", encoding="utf-8")
    return Finding(
        id="HBS-2026-0042",
        rule="MASVS-CRYPTO-1/weak-cipher-des",
        title="DES/ECB used for local data encryption",
        evidence=Evidence(
            artifact="Vault.java",
            entity="com.acme.Vault.encrypt",
            location=EvidenceLocation(line=2),
            snippet_hash=core_evidence.snippet_hash(_LINE),
        ),
    )


def test_verifier_confirms_intact_artifact(tmp_path) -> None:
    finding = _make(tmp_path, _LINE)
    assert core_evidence.verify(finding, tmp_path) is True


def test_verifier_detects_tampering(tmp_path) -> None:
    finding = _make(tmp_path, _LINE)
    (tmp_path / "Vault.java").write_text("tampered\n", encoding="utf-8")
    assert core_evidence.verify(finding, tmp_path) is False


def test_verifier_rejects_missing_artifact(tmp_path) -> None:
    finding = _make(tmp_path, _LINE)
    (tmp_path / "Vault.java").unlink()
    assert core_evidence.verify(finding, tmp_path) is False


def test_verifier_rejects_traversal(tmp_path) -> None:
    artifact = tmp_path / "Vault.java"
    artifact.write_text(_LINE + "\n", encoding="utf-8")
    finding = Finding(
        id="HBS-2026-0043",
        rule="X/Y",
        title="t",
        evidence=Evidence(
            artifact="../../etc/passwd",
            entity="x",
            location=EvidenceLocation(line=1),
            snippet_hash=core_evidence.snippet_hash(_LINE),
        ),
    )
    assert core_evidence.verify(finding, tmp_path) is False


def test_verifier_rejects_out_of_range_line(tmp_path) -> None:
    artifact = tmp_path / "Vault.java"
    artifact.write_text(_LINE + "\n", encoding="utf-8")
    finding = Finding(
        id="HBS-2026-0044",
        rule="X/Y",
        title="t",
        evidence=Evidence(
            artifact="Vault.java",
            entity="x",
            location=EvidenceLocation(line=99),
            snippet_hash=core_evidence.snippet_hash(_LINE),
        ),
    )
    assert core_evidence.verify(finding, tmp_path) is False
