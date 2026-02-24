"""Container integrity checks (core/integrity.py) - pure, in-process.

The NetForensiq forged-header indicators: a ZIP has two directory views
(local headers on disk + central directory at the end). Tools that read
only the central directory can be shown different content than tools that
walk local headers. These checks compare both views byte-for-byte and
flag every mismatch as evasion evidence (Tier 2 material).

All checks are pure functions over raw bytes; findings cite the integrity
dump the facade materialised in the workspace.
"""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path

from heisenberg.core.dex import looks_like_dex
from heisenberg.core.evidence import snippet_hash
from heisenberg.models.evidence import Evidence, EvidenceLocation
from heisenberg.models.finding import Confidence, Finding, Severity

EVIDENCE_ARTIFACT = "integrity/integrity.dump.txt"

_SIG_LOCAL = b"PK\x03\x04"
_SIG_CENTRAL = b"PK\x01\x02"
_SIG_EOCD = b"PK\x05\x06"

_RULE_PREFIX = "HBS-INTEGRITY"


def _finding(n: int, title: str, evidence_line: int, snippet: str, severity: Severity) -> Finding:
    return Finding(
        id=f"{_RULE_PREFIX}-{n:03d}",
        rule=f"{_RULE_PREFIX}",
        title=title,
        severity=severity,
        tier_contribution=2,
        confidence=Confidence.HIGH,
        evidence=Evidence(
            artifact=EVIDENCE_ARTIFACT,
            entity="zip-container",
            location=EvidenceLocation(line=evidence_line),
            snippet_hash=snippet_hash(snippet),
        ),
        masvs=(),
        m1_m10=("M7",),
        remediation="Rebuild the archive with a canonical tool (zipalgin-free, single directory view) and re-sign it.",
        limits="structural mismatch only: cryptographic signature validity is checked by core/identity.py",
    )


def analyse(path: Path, member_names: list[str]) -> tuple[tuple[Finding, ...], tuple[str, ...]]:
    """Compare local headers, central directory and EOCD for mismatches.

    ``member_names`` is the central-directory view (order preserved).
    Returns (findings, dump_lines). Never raises on malformed input - the
    malformation itself is the finding.
    """
    data = path.read_bytes()
    lines: list[str] = []
    findings: list[Finding] = []

    def note(text: str) -> int:
        lines.append(text)
        return len(lines)

    # --- EOCD locate (last occurrence wins, like the platform) and walk
    # the central directory from the EOCD-declared offset (never from a
    # raw signature search - DEX payloads can contain arbitrary bytes).
    eocd_off = data.rfind(_SIG_EOCD)
    cd_offset = -1
    if eocd_off >= 0:
        comment_len = struct.unpack_from("<H", data, eocd_off + 20)[0]
        cd_size = struct.unpack_from("<I", data, eocd_off + 12)[0]
        cd_offset = struct.unpack_from("<I", data, eocd_off + 16)[0]
        trailing = len(data) - (eocd_off + 22 + comment_len)
        line = note(f"eocd: offset={eocd_off} cd_offset={cd_offset} cd_size={cd_size} comment_len={comment_len} trailing_bytes={trailing}")
        if trailing > 0:
            findings.append(
                _finding(len(findings) + 1, f"{trailing} byte(s) of hidden data after the ZIP EOCD", line, lines[-1], Severity.MEDIUM)
            )
        if cd_offset + cd_size > eocd_off:
            findings.append(
                _finding(len(findings) + 1, "central directory declared size overlaps the EOCD record (corrupt or forged)", line, lines[-1], Severity.HIGH)
            )
    else:
        note("eocd: ABSENT (zip has no end record)")
        findings.append(_finding(len(findings) + 1, "ZIP end-of-central-directory record missing", 1, lines[0], Severity.HIGH))

    # --- walk central directory entries from the declared offset
    seen_names: dict[str, int] = {}
    name_count = 0
    cd_off = cd_offset if cd_offset >= 0 else data.find(_SIG_CENTRAL)
    while cd_off >= 0 and cd_off + 46 <= len(data) and data[cd_off : cd_off + 4] == _SIG_CENTRAL:
        (
            _vmade, _vneed, _flags, method, _mtime, _mdate, _crc,
            csize, usize, name_len, extra_len, _comment_len,
            _dsk, _iat, _extattr, local_off,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, cd_off + 4)
        name = data[cd_off + 46 : cd_off + 46 + name_len]
        try:
            name_str = name.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - bytes are untrusted
            name_str = name.hex()
        name_count += 1
        dup_line = note(f"cd[{name_count}] name={name_str} method={method} csize={csize} usize={usize} local_off={local_off}")

        if name_str in seen_names:
            findings.append(
                _finding(len(findings) + 1, f"duplicate ZIP entry '{name_str}' - the second write shadows the first", dup_line, lines[-1], Severity.MEDIUM)
            )
        seen_names[name_str] = name_count

        # --- local header comparison
        if local_off + 30 <= len(data):
            l_name_len = struct.unpack_from("<H", data, local_off + 26)[0]
            l_name = data[local_off + 30 : local_off + 30 + l_name_len]
            l_sig = data[local_off : local_off + 4]
            l_flags = struct.unpack_from("<H", data, local_off + 6)[0]
            l_method = struct.unpack_from("<H", data, local_off + 8)[0]
            mismatch = l_name != name or l_sig != _SIG_LOCAL
            note(
                f"  local[{name_count}] sig={'OK' if l_sig == _SIG_LOCAL else 'BAD'} name={'OK' if l_name == name else 'DIFFERS'} "
                f"method={l_method} flags=0x{l_flags:04x}"
            )
            if mismatch:
                findings.append(
                    _finding(
                        len(findings) + 1,
                        f"local header for '{name_str}' does not match the central directory (forged entry view)",
                        len(lines),
                        lines[-1],
                        Severity.HIGH,
                    )
                )
            if csize and usize and csize < usize // 100:
                findings.append(
                    _finding(
                        len(findings) + 1,
                        f"entry '{name_str}' expands >100x on decompression ({csize} -> {usize} bytes)",
                        dup_line,
                        lines[dup_line - 1],
                        Severity.LOW,
                    )
                )
        else:
            note(f"  local[{name_count}] offset {local_off} outside file")
            findings.append(
                _finding(len(findings) + 1, f"local header offset for '{name_str}' points outside the file", len(lines), lines[-1], Severity.HIGH)
            )
        cd_off = data.find(_SIG_CENTRAL, cd_off + 46 + name_len + extra_len)

    if name_count != len(member_names):
        line = note(f"cd-walk found {name_count} entries, zipfile saw {len(member_names)}")
        findings.append(
            _finding(len(findings) + 1, "raw central-directory walk disagrees with the ZIP reader (hidden entries)", line, lines[-1], Severity.HIGH)
        )

    # --- content magic checks
    if "AndroidManifest.xml" in seen_names:
        line = note("manifest: present")
    else:
        line = note("manifest: ABSENT")
        findings.append(
            _finding(len(findings) + 1, "no AndroidManifest.xml in the archive (not a valid APK)", line, lines[-1], Severity.HIGH)
        )

    return tuple(findings), tuple(lines)


def content_magics(path: Path, manifest_magic: bytes | None, dex_magics: list[tuple[str, bytes | None]]) -> tuple[tuple[Finding, ...], tuple[str, ...]]:
    """Second family: binary-content magic checks (AXML/DEX forgery).

    ``dex_magics``: (entry_name, first_4_bytes) pairs for classes*.dex.
    """
    lines: list[str] = []
    findings: list[Finding] = []

    def note(text: str) -> int:
        lines.append(text)
        return len(lines)

    if manifest_magic is not None:
        ok = int.from_bytes(manifest_magic[:4], "little") == 0x00080003
        line = note(f"AndroidManifest.xml first4=0x{manifest_magic[:4].hex()} axml={'OK' if ok else 'NOT-AXML'}")
        if not ok:
            findings.append(
                _finding(len(findings) + 1, "AndroidManifest.xml does not start with the binary-XML magic (forged or plain XML)", line, lines[-1], Severity.HIGH)
            )
    for name, magic in dex_magics:
        ok = magic is not None and looks_like_dex(magic)
        line = note(f"{name} first4={magic.hex() if magic else 'none'} dex={'OK' if ok else 'NOT-DEX'}")
        if not ok:
            findings.append(
                _finding(len(findings) + 1, f"{name} does not carry the DEX magic (mislabelled entry)", line, lines[-1], Severity.MEDIUM)
            )
    return tuple(findings), tuple(lines)


def zip_member_names(path: Path) -> list[str]:
    """Central-directory view via the stdlib reader (order preserved)."""
    try:
        with zipfile.ZipFile(path) as archive:
            return archive.namelist()
    except (zipfile.BadZipFile, OSError):
        return []


__all__ = ["analyse", "content_magics", "zip_member_names", "EVIDENCE_ARTIFACT"]
