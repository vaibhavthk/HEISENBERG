"""Signer identity (core/identity.py) - pure, in-process.

Reads (never cryptographically verifies - that stays with engines):
  - v1 / JAR signing: META-INF/*.SF + *.RSA|DSA|EC (PKCS#7 certificates)
  - v2 / v3 APK Signing Block: magic "APK Sig Block 42", block IDs
    v2=0x7109871a, v3=0xf05368c0, per the official spec at
    source.android.com/docs/security/features/apksigning.

Reference key: sha256 of the signer certificate DER - stable identity
across rebuilds and renames (the reference-key idea).
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable
from pathlib import Path

from heisenberg.core.der import cert_serial, cert_subject, pkcs7_certificates
from heisenberg.core.evidence import snippet_hash
from heisenberg.models.component import SignerInfo
from heisenberg.models.evidence import Evidence, EvidenceLocation
from heisenberg.models.finding import Confidence, Finding, Severity

BLOCK_MAGIC = b"APK Sig Block 42"
V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0

_SIG_ALGO_NAMES = {
    0x0101: "rsassa-pss-sha256",
    0x0102: "rsassa-pss-sha512",
    0x0103: "rsapkcs1-sha256",
    0x0104: "rsapkcs1-sha512",
    0x0201: "ecdsa-sha256",
    0x0202: "ecdsa-sha512",
    0x0301: "dsa-sha256",
}

DUMP_ARTIFACT = "signing/signing.dump.txt"


def _read_eocd(data: bytes) -> tuple[int, int, int] | None:
    """Returns (cd_offset, cd_size, eocd_offset) or None."""
    pos = data.rfind(b"PK\x05\x06")
    if pos < 0 or pos + 22 > len(data):
        return None
    _disk, _cd_disk, _cd_entries_disk, _cd_entries_total, cd_size, cd_offset = struct.unpack_from(
        "<HHHHII", data, pos + 4
    )
    return cd_offset, cd_size, pos


def find_signing_block(data: bytes) -> tuple[int, int] | None:
    """Locate the APK Signing Block; returns (block_start, block_end=cd_offset)."""
    eocd = _read_eocd(data)
    if eocd is None:
        return None
    cd_offset, _, _ = eocd
    if cd_offset < 32 or cd_offset > len(data):
        return None
    if data[cd_offset - 16 : cd_offset] != BLOCK_MAGIC:
        return None
    footer_size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    block_start = cd_offset - footer_size - 8
    if block_start < 0 or block_start + 8 > cd_offset:
        return None
    leading_size = struct.unpack_from("<Q", data, block_start)[0]
    if leading_size != footer_size:
        return None
    return block_start, cd_offset


def _parse_id_value_pairs(data: bytes, start: int, end: int) -> list[tuple[int, bytes]]:
    pairs: list[tuple[int, bytes]] = []
    off = start
    while off + 12 <= end:
        pair_total = struct.unpack_from("<Q", data, off)[0]
        if pair_total < 4 or off + 8 + pair_total > end:
            break
        pair_id = struct.unpack_from("<I", data, off + 8)[0]
        value = data[off + 12 : off + 8 + pair_total]
        pairs.append((pair_id, value))
        off += 8 + pair_total
    return pairs


def _lp_seq(value: bytes) -> list[bytes]:
    """Split a uint32-length-prefixed sequence of uint32-length-prefixed items."""
    items: list[bytes] = []
    off = 0
    if len(value) < 4:
        return items
    seq_len = struct.unpack_from("<I", value, 0)[0]
    off = 4
    end = min(len(value), 4 + seq_len)
    while off + 4 <= end:
        item_len = struct.unpack_from("<I", value, off)[0]
        off += 4
        if off + item_len > len(value):
            break
        items.append(value[off : off + item_len])
        off += item_len
    return items


def _read_lp(data: bytes, off: int) -> tuple[bytes, int]:
    """Read one uint32-length-prefixed blob at ``off``."""
    if off + 4 > len(data):
        return b"", off
    n = struct.unpack_from("<I", data, off)[0]
    off += 4
    blob = data[off : off + n]
    return blob, off + n


def _signer_certificates(signer: bytes) -> tuple[list[bytes], list[str]]:
    """v2/v3 signer -> (cert DERs, algorithm names).

    signer = lp(signed-data) + lp(signatures) + lp(public-key);
    signed-data = lp(digests) + lp(certificates) + lp(attributes);
    signatures = lp-sequence of (algo-id + lp(signature)).
    """
    certs: list[bytes] = []
    algos: list[str] = []
    signed_data, off = _read_lp(signer, 0)
    _signatures, off = _read_lp(signer, off)
    # public key (length-prefixed) is not needed for identity
    if not signed_data:
        return certs, algos
    _digests, inner = _read_lp(signed_data, 0)
    certs_blob, inner = _read_lp(signed_data, inner)
    cursor = 0
    while cursor + 4 <= len(certs_blob):
        cert, cursor = _read_lp(certs_blob, cursor)
        if cert:
            certs.append(cert)
    for signature in _lp_seq(_signatures):
        if len(signature) >= 4:
            algo_id = struct.unpack_from("<I", signature, 0)[0]
            name = _SIG_ALGO_NAMES.get(algo_id)
            if name:
                algos.append(name)
    return certs, algos


def analyse(
    path: Path,
    member_names: list[str],
    read_member: Callable[[str], bytes],
) -> tuple[tuple[Finding, ...], SignerInfo, tuple[str, ...]]:
    """Determine the signing scheme and signer certificate identity.

    ``read_member(name) -> bytes`` is a callback the facade supplies (L1
    stays pure; the bytes arrive as arguments). Returns (findings,
    signer_info, dump_lines).
    """
    data = path.read_bytes()
    lines: list[str] = []
    findings: list[Finding] = []

    schemes: list[str] = []
    certificates: list[bytes] = []
    algorithms: list[str] = []

    # --- v2/v3 signing block
    block = find_signing_block(data)
    if block is not None:
        block_start, cd_offset = block
        pairs = _parse_id_value_pairs(data, block_start + 8, block_start + 8 + struct.unpack_from("<Q", data, block_start)[0] - 24)
        lines.append(f"signing-block: present start={block_start} end={cd_offset}")
        for pair_id, value in pairs:
            if pair_id == V2_BLOCK_ID:
                schemes.append("v2")
                signers = _lp_seq(value)
                lines.append(f"scheme-v2: signers={len(signers)}")
                for signer in signers:
                    certs, algos = _signer_certificates(signer)
                    certificates.extend(certs)
                    algorithms.extend(algos)
            elif pair_id == V3_BLOCK_ID:
                schemes.append("v3")
                signers = _lp_seq(value)
                lines.append(f"scheme-v3: signers={len(signers)}")
                for signer in signers:
                    certs, algos = _signer_certificates(signer)
                    certificates.extend(certs)
                    algorithms.extend(algos)
            else:
                lines.append(f"pair: id=0x{pair_id:08x} len={len(value)}")
    else:
        lines.append("signing-block: absent")

    # --- v1 JAR signature files
    v1_files = [n for n in member_names if n.startswith("META-INF/")]
    sf_files = [n for n in v1_files if n.upper().endswith(".SF")]
    sig_files = [n for n in v1_files if n.upper().endswith((".RSA", ".DSA", ".EC"))]
    if sf_files:
        schemes.append("v1")
    lines.append(f"scheme-v1: .SF={sf_files or 'none'} certs={sig_files or 'none'}")
    for sig_file in sig_files:
        try:
            pkcs7 = read_member(sig_file)
        except Exception:  # noqa: BLE001 - untrusted archive
            continue
        certificates.extend(pkcs7_certificates(pkcs7))

    if not schemes:
        lines.append("signature: UNSIGNED")
        unsigned_line = len(lines)
    if not schemes:
        findings.append(
            Finding(
                id="HBS-ID-001",
                rule="HBS-IDENTITY-UNSIGNED",
                title="Package is not signed (no v1/v2/v3 signature found)",
                severity=Severity.HIGH,
                tier_contribution=2,
                confidence=Confidence.HIGH,
                evidence=Evidence(
                    artifact=DUMP_ARTIFACT,
                    entity="zip-container",
                    location=EvidenceLocation(line=unsigned_line),
                    snippet_hash=snippet_hash(lines[unsigned_line - 1]),
                ),
                masvs=(),
                m1_m10=("M8",),
                remediation="Sign the release build with apksigner (v2/v3) before distribution.",
                limits="signature *validity* is not verified in-process; only its presence is",
            )
        )
    elif not certificates:
        lines.append("certificates: none parsed")

    subject = cert_subject(certificates[0]) if certificates else None
    serial = cert_serial(certificates[0]) if certificates else None
    cert_digest = hashlib.sha256(certificates[0]).hexdigest() if certificates else None
    reference_key = f"refkey:{cert_digest[:16]}" if cert_digest else None
    if subject:
        lines.append(f"signer: subject={subject}")
    if cert_digest:
        lines.append(f"signer: cert-sha256={cert_digest}")
        lines.append(f"signer: reference-key={reference_key}")

    scheme = "+".join(dict.fromkeys(schemes)) if schemes else "unsigned"
    signer_info = SignerInfo(
        scheme=scheme,
        cert_subject=subject,
        cert_serial=serial,
        cert_sha256=cert_digest,
        reference_key=reference_key,
        algorithms=tuple(dict.fromkeys(algorithms)),
        valid=None,
    )
    return tuple(findings), signer_info, tuple(lines)


__all__ = ["BLOCK_MAGIC", "DUMP_ARTIFACT", "V2_BLOCK_ID", "V3_BLOCK_ID", "analyse", "find_signing_block"]
