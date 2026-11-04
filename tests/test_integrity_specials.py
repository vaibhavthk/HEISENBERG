"""Integrity specials (tests/test_integrity_specials.py).

The crafted-malformation fixtures: forged local header, unsigned, and a
trailing-junk variant. Plus the evidence tamper test (verification must
actually re-read and re-hash - not rubber-stamp).
"""

from __future__ import annotations

import zipfile

from heisenberg import api
from heisenberg.core.integrity import analyse, zip_member_names
from heisenberg.models.options import ScanOptions


def test_forged_local_header_detected(forged_apk) -> None:
    names = zip_member_names(forged_apk)
    findings, lines = analyse(forged_apk, names)
    titles = " ".join(f.title for f in findings)
    assert "does not match the central directory" in titles


def test_forged_local_header_flagged_in_scan(forged_apk) -> None:
    r = api.scan(forged_apk, options=ScanOptions())
    rules = {f.rule for f in r.findings}
    assert "HBS-INTEGRITY" in rules
    forged = [f for f in r.findings if "forged entry view" in f.title]
    assert forged and forged[0].verified is True


def test_zip_still_readable_by_stdlib(forged_apk) -> None:
    with zipfile.ZipFile(forged_apk) as archive:
        assert "AndroidManifest.xml" in archive.namelist()


def test_trailing_junk_detected(forged_apk, tmp_path) -> None:
    import shutil

    target = tmp_path / "junk.apk"
    shutil.copyfile(forged_apk, target)
    with open(target, "ab") as handle:
        handle.write(b"\xde\xad\xbe\xef" * 4)  # hidden data after EOCD
    findings, _lines = analyse(target, zip_member_names(target))
    assert any("hidden data after the ZIP EOCD" in f.title for f in findings)


def test_duplicate_entry_detected(tmp_path) -> None:
    import struct

    # Craft: two central entries with the same name, one real local file.
    buf = bytearray()
    name = b"AndroidManifest.xml"
    data = b"\x00" * 16
    crc = 0
    local_off = 0
    buf += b"PK\x03\x04" + struct.pack("<HHHHH", 20, 0, 0, 0, 0)
    buf += struct.pack("<III", crc, len(data), len(data))
    buf += struct.pack("<HH", len(name), 0) + name + data
    central = bytearray()
    for _ in range(2):
        central += b"PK\x01\x02" + struct.pack(
            "<HHHHHHIIIHHHHHII", 20, 20, 0, 0, 0, 0, crc, len(data), len(data),
            len(name), 0, 0, 0, 0, 0, local_off,
        ) + name
    cd_offset = len(buf)
    buf += central
    buf += b"PK\x05\x06" + struct.pack("<HHHHIIH", 0, 0, 2, 2, len(central), cd_offset, 0)
    target = tmp_path / "dup.apk"
    target.write_bytes(bytes(buf))
    findings, _lines = analyse(target, [])
    assert any("duplicate ZIP entry" in f.title for f in findings)


def test_missing_manifest_detected(tmp_path) -> None:
    target = tmp_path / "notapk.zip"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("readme.txt", "hello")
    findings, _lines = analyse(target, ["readme.txt"])
    assert any("no AndroidManifest.xml" in f.title for f in findings)


def test_evidence_verification_detects_tampering(demo_good_apk, tmp_path, monkeypatch) -> None:
    """Corrupt the workspace dump AFTER the scan: verification must fail.

    This proves verify() re-reads and re-hashes - a moving artifact can
    never keep a stale 'verified' badge.
    """
    import json

    from heisenberg.core import evidence as core_evidence

    r = api.scan(demo_good_apk, options=ScanOptions())
    assert r.findings and all(f.verified for f in r.findings)

    # locate the workspace via THIS scan's evidence chain
    index = api.cache_root() / "evidence-index.json"
    entries = json.loads(index.read_text(encoding="utf-8"))
    chain_id = f"ev-{r.findings[0].id.lower()}"
    assert chain_id in entries, f"evidence index must carry {chain_id}"
    workspace = entries[chain_id]["workspace"]
    assert workspace

    # re-verify directly: must pass
    ok = all(
        core_evidence.verify(f, __import__("pathlib").Path(workspace))
        for f in r.findings
    )
    assert ok

    # tamper: rewrite the first finding's cited line
    finding = r.findings[0]
    assert finding.evidence is not None
    artifact = __import__("pathlib").Path(workspace) / finding.evidence.artifact
    text = artifact.read_text(encoding="utf-8").splitlines()
    line = finding.evidence.location.line - 1
    text[line] = text[line] + " TAMPERED"
    artifact.write_text("\n".join(text), encoding="utf-8")

    assert core_evidence.verify(finding, __import__("pathlib").Path(workspace)) is False


def test_verify_refuses_traversal(demo_good_apk) -> None:
    from pathlib import Path

    from heisenberg.core import evidence as core_evidence
    from heisenberg.models.evidence import Evidence, EvidenceLocation

    r = api.scan(demo_good_apk, options=ScanOptions())
    base = next(iter(r.findings))
    evil = __import__("dataclasses").replace(
        base,
        evidence=Evidence(
            artifact="../../etc/passwd",
            entity="x",
            location=EvidenceLocation(line=1),
            snippet_hash="sha256:" + "0" * 64,
        ),
    )
    assert core_evidence.verify(evil, Path(api.cache_root())) is False
