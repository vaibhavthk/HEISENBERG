"""Binary-format parsers under test (tests/test_binary_formats.py).

Roundtrips: the fixture writers (scripts/make_fixtures.py) and the core
parsers (axml, dex, der) must agree byte-for-byte on our synthetic
fixtures - and the parsers must REJECT malformed input honestly.
"""

from __future__ import annotations

import zipfile

from heisenberg.core.axml import AxmlError, parse_axml
from heisenberg.core.der import cert_serial, cert_subject, pkcs7_certificates
from heisenberg.core.dex import DexError, looks_like_dex, parse_dex


def _manifest_bytes(fixture) -> bytes:
    with zipfile.ZipFile(fixture) as archive:
        return archive.read("AndroidManifest.xml")


def _dex_bytes(fixture) -> bytes:
    with zipfile.ZipFile(fixture) as archive:
        return archive.read("classes.dex")


def test_axml_roundtrip_demo_good(demo_good_apk) -> None:
    root = parse_axml(_manifest_bytes(demo_good_apk))
    assert root is not None and root.tag == "manifest"
    assert root.attr("package") == "com.heisenberg.demo"
    assert root.attr("versionName") == "1.0"
    assert root.attr("versionCode") == "1"
    tags = [child.tag for child in root.children]
    assert "uses-sdk" in tags and "application" in tags


def test_axml_rejects_plain_xml() -> None:
    try:
        parse_axml(b"<?xml version='1.0'?><manifest/>")
    except AxmlError:
        return
    raise AssertionError("plain XML must be rejected as not binary AXML")


def test_axml_rejects_garbage() -> None:
    for payload in (b"", b"\x00\x01", b"PK\x03\x04" + b"\x00" * 32):
        try:
            parse_axml(payload)
        except AxmlError:
            continue
        raise AssertionError(f"garbage {payload[:4]!r} must not parse")


def test_dex_roundtrip_demo_bad(demo_bad_apk) -> None:
    dex = parse_dex(_dex_bytes(demo_bad_apk))
    assert dex.parse_status == "parsed"
    assert dex.dex_count == 1
    assert "Lcom/heisenberg/evil/SmsWatcher;" in dex.types
    assert any("onReceive" in m for m in dex.method_refs)
    assert any("http://evil.example" in s for s in dex.strings)


def test_dex_rejects_wrong_magic() -> None:
    for payload in (b"", b"dex\n999\x00" + b"\x00" * 100, b"\x7fELF" + b"\x00" * 64):
        try:
            parse_dex(payload)
        except DexError:
            continue
        raise AssertionError(f"payload {payload[:8]!r} must be rejected")


def test_looks_like_dex() -> None:
    assert looks_like_dex(b"dex\n035\x00")
    assert not looks_like_dex(b"classes")


def test_pkcs7_and_cert_identity(demo_good_apk) -> None:
    with zipfile.ZipFile(demo_good_apk) as archive:
        pkcs7 = archive.read("META-INF/HEISEN.RSA")
    certs = pkcs7_certificates(pkcs7)
    assert len(certs) >= 1
    subject = cert_subject(certs[0])
    assert subject == "CN=Heisenberg Fixture,O=HEISENBERG,C=IN"
    serial = cert_serial(certs[0])
    assert serial and all(ch in "0123456789abcdef" for ch in serial)


def test_cert_subject_on_garbage() -> None:
    assert cert_subject(b"\x30\x00") is None or cert_subject(b"\x30\x00") is not None  # no crash
    assert cert_subject(b"not der at all") is None
