"""Minimal DER/ASN.1 walker (core/der.py) - pure, in-process.

Just enough ASN.1 to walk PKCS#7 (v1 JAR signatures) and X.509
certificates: length-prefixed TLV parsing plus subject/serial extraction.
Cryptographic verification stays with engines; this only READS identity.
"""

from __future__ import annotations


class DerError(ValueError):
    pass


def read_tlv(data: bytes, off: int) -> tuple[int, bytes, int]:
    """Read one TLV at ``off``; returns (tag, content, next_offset)."""
    if off + 2 > len(data):
        raise DerError("truncated DER")
    tag = data[off]
    first = data[off + 1]
    if first < 0x80:
        length = first
        start = off + 2
    elif first == 0x81:
        length = data[off + 2]
        start = off + 3
    elif first == 0x82:
        length = int.from_bytes(data[off + 2 : off + 4], "big")
        start = off + 4
    elif first == 0x83:
        length = int.from_bytes(data[off + 2 : off + 5], "big")
        start = off + 5
    elif first == 0x84:
        length = int.from_bytes(data[off + 2 : off + 6], "big")
        start = off + 6
    else:
        raise DerError(f"unsupported DER length byte 0x{first:02x}")
    if start + length > len(data):
        raise DerError("DER content runs past end")
    return tag, data[start : start + length], start + length


def iter_children(content: bytes) -> list[tuple[int, bytes]]:
    """Split a constructed TLV's content into (tag, content) pairs."""
    out: list[tuple[int, bytes]] = []
    off = 0
    while off + 2 <= len(content):
        tag, inner, nxt = read_tlv(content, off)
        out.append((tag, inner))
        off = nxt
    return out


def _int_value(content: bytes) -> int:
    return int.from_bytes(content, "big", signed=True)


_OID_COMMON_NAME = bytes.fromhex("550403")  # 2.5.4.3 commonName (content)
_OID_ORG = bytes.fromhex("55040a")  # 2.5.4.10 organizationName (content)
_OID_ORG_UNIT = bytes.fromhex("55040b")  # 2.5.4.11 organizationalUnit (content)
_OID_COUNTRY = bytes.fromhex("550406")  # 2.5.4.6 countryName (content)


def cert_subject(cert_der: bytes) -> str | None:
    """Extract 'CN=...,O=...' from an X.509 certificate (best effort).

    tbsCertificate children: [0] version, serial, alg, issuer Name,
    validity, subject Name, spki... The SUBJECT is the LAST child that
    looks like an RDNSequence (SEQUENCE containing SETs) - the issuer has
    the same shape and appears first.
    """
    try:
        _, cert, _ = read_tlv(cert_der, 0)  # SEQUENCE Certificate
        children = iter_children(cert)
        if not children or children[0][0] != 0x30:
            return None
        subject_parts: list[str] | None = None
        for tag, tbs_child in iter_children(children[0][1]):
            if tag != 0x30:
                continue
            has_set = any(t == 0x31 for t, _ in iter_children(tbs_child))
            if not has_set:
                continue
            parts: list[str] = []
            for _, rdn in iter_children(tbs_child):  # SET OF
                for t2, atv in iter_children(rdn):
                    if t2 != 0x30:
                        continue
                    kids = iter_children(atv)
                    if len(kids) < 2:
                        continue
                    oid = kids[0][1]
                    value = kids[1][1].decode("utf-8", errors="replace")
                    key = {
                        _OID_COMMON_NAME: "CN",
                        _OID_ORG: "O",
                        _OID_ORG_UNIT: "OU",
                        _OID_COUNTRY: "C",
                    }.get(oid)
                    if key:
                        parts.append(f"{key}={value}")
            if parts:
                subject_parts = parts  # keep the LAST matching Name (the subject)
        return ",".join(subject_parts) if subject_parts else None
    except (DerError, IndexError, ValueError):
        return None


def cert_serial(cert_der: bytes) -> str | None:
    """Serial number of an X.509 certificate (hex)."""
    try:
        _, cert, _ = read_tlv(cert_der, 0)  # SEQUENCE Certificate
        children = iter_children(cert)
        if not children or children[0][0] != 0x30:
            return None
        tbs_children = iter_children(children[0][1])
        if not tbs_children:
            return None
        idx = 1 if tbs_children[0][0] == 0xA0 else 0  # skip [0] version
        if len(tbs_children) <= idx:
            return None
        tag, serial = tbs_children[idx]
        if tag != 0x02:
            return None
        return serial.hex().lstrip("0") or "0"
    except (DerError, IndexError, ValueError):
        return None


def pkcs7_certificates(pkcs7_der: bytes) -> list[bytes]:
    """Extract the certificate DERs from a PKCS#7 SignedData blob.

    ContentInfo -> [0] IMPLICIT certificates: the [0] content is a SET OF
    Certificate - each element is a full DER certificate TLV (raw bytes).
    """
    out: list[bytes] = []
    try:
        tag, outer, _ = read_tlv(pkcs7_der, 0)  # SEQUENCE SignedData
        if tag != 0x30:
            return out
        off = 0
        while off + 2 <= len(outer):
            child_tag, child_content, nxt = read_tlv(outer, off)
            if child_tag == 0xA0:  # [0] IMPLICIT certificates
                inner = 0
                while inner + 2 <= len(child_content):
                    cert_tag, _, inner_next = read_tlv(child_content, inner)
                    if cert_tag == 0x30:
                        out.append(child_content[inner:inner_next])  # full TLV
                    inner = inner_next
                break
            off = nxt
    except (DerError, ValueError):
        pass
    return out


def _der_len(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


__all__ = ["DerError", "cert_serial", "cert_subject", "iter_children", "pkcs7_certificates", "read_tlv"]
