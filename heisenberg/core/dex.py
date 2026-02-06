"""DEX string/type/method-reference parser (core/dex.py) - pure, in-process.

Parses the DEX header, string pool (MUTF-8), type ids, method and field
references directly from ``classes*.dex`` bytes. This is the in-process
fallback for the whole "surface analysis" family (permissions-vs-APIs,
endpoints, secrets, SDK inventory, obfuscation triage) when no external
engine is installed - the zero-engine baseline.

Header layout (offsets): magic 0..8, checksum 8..12, signature 12..32,
file_size 32..36, header_size 36..40 (0x70), endian 40..44, link 44..52,
map_off 52..56, string_ids 56..64, type_ids 64..72, proto 72..80,
field_ids 80..88, method_ids 88..96, class_defs 96..104, data 104..112.
"""

from __future__ import annotations

from heisenberg.models.component import DexInfo

DEX_MAGIC = b"dex\n"
DEX_VERSIONS = (b"035\x00", b"036\x00", b"037\x00", b"038\x00", b"039\x00")
HEADER_SIZE = 0x70


class DexError(ValueError):
    """Raised when a DEX payload is malformed; recorded honestly."""


def _u32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off : off + 4], "little")


def _uleb128(data: bytes, off: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if off >= len(data):
            raise DexError("uleb128 runs past end of DEX")
        byte = data[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, off
        shift += 7


def _decode_mutf8(raw: bytes) -> str:
    """MUTF-8 -> str. Tolerant: replaces invalid sequences."""
    return raw.decode("utf-8", errors="replace")


def _strings_from(data: bytes, count: int, offsets_off: int) -> tuple[str, ...]:
    strings: list[str] = []
    for i in range(count):
        item_off = _u32(data, offsets_off + 4 * i)
        _size, pos = _uleb128(data, item_off)
        # MUTF-8 strings are NUL-terminated; find the terminator safely.
        end = min(len(data), pos + 0x10000)
        for j in range(pos, end):
            if data[j] == 0:
                end = j
                break
        strings.append(_decode_mutf8(data[pos:end]))
    return tuple(strings)


def parse_dex(data: bytes) -> DexInfo:
    """Parse one DEX payload into strings/types/method_refs/field_refs.

    Never executes code; never unpacks more than the id tables. A malformed
    DEX raises DexError - the caller records an honest ledger row.
    """
    if len(data) < HEADER_SIZE:
        raise DexError("DEX shorter than its header")
    if data[:4] != DEX_MAGIC or data[4:8] not in DEX_VERSIONS:
        raise DexError(f"bad DEX magic: {data[:8]!r}")

    string_count, string_off = _u32(data, 56), _u32(data, 60)
    type_count, type_off = _u32(data, 64), _u32(data, 68)
    method_count, method_off = _u32(data, 88), _u32(data, 92)
    field_count, field_off = _u32(data, 80), _u32(data, 84)
    class_count = _u32(data, 96)

    if string_off == 0 or string_count == 0:
        raise DexError("DEX declares no strings")
    if string_off + 4 * string_count > len(data):
        raise DexError("string id table out of bounds")

    strings = _strings_from(data, string_count, string_off)

    types: list[str] = []
    if type_off and type_count:
        for i in range(type_count):
            idx = _u32(data, type_off + 4 * i)
            types.append(strings[idx] if idx < len(strings) else f"@idx{idx}")

    def _pair(idx: int) -> str:
        return strings[idx] if idx < len(strings) else f"@idx{idx}"

    method_refs: list[str] = []
    if method_off and method_count and len(data) >= method_off + 8 * method_count:
        for i in range(method_count):
            base = method_off + 8 * i
            class_idx = int.from_bytes(data[base : base + 2], "little")
            name_idx = _u32(data, base + 4)
            method_refs.append(f"{_pair(class_idx)}->{_pair(name_idx)}")

    field_refs: list[str] = []
    if field_off and field_count and len(data) >= field_off + 8 * field_count:
        for i in range(field_count):
            base = field_off + 8 * i
            class_idx = int.from_bytes(data[base : base + 2], "little")
            name_idx = _u32(data, base + 4)
            field_refs.append(f"{_pair(class_idx)}->{_pair(name_idx)}")

    return DexInfo(
        parse_status="parsed",
        dex_count=1,
        strings=strings,
        types=tuple(types),
        method_refs=tuple(method_refs),
        field_refs=tuple(field_refs),
        class_defs=class_count,
    )


def merge_dexes(dexes: list[DexInfo]) -> DexInfo:
    """Merge several parsed DEX files into one surface summary."""
    if not dexes:
        return DexInfo(parse_status="missing", dex_count=0)
    statuses = {d.parse_status for d in dexes}
    status = "parsed" if statuses == {"parsed"} else "partial"
    strings: list[str] = []
    types: list[str] = []
    methods: list[str] = []
    fields: list[str] = []
    seen_str: set[str] = set()
    seen_typ: set[str] = set()
    for dex in dexes:
        for s in dex.strings:
            if s not in seen_str:
                seen_str.add(s)
                strings.append(s)
        for t in dex.types:
            if t not in seen_typ:
                seen_typ.add(t)
                types.append(t)
        methods.extend(dex.method_refs)
        fields.extend(dex.field_refs)
    return DexInfo(
        parse_status=status,
        dex_count=len(dexes),
        strings=tuple(strings),
        types=tuple(types),
        method_refs=tuple(methods),
        field_refs=tuple(fields),
        class_defs=sum(d.class_defs for d in dexes),
    )


def looks_like_dex(data: bytes) -> bool:
    return len(data) >= 8 and data[:4] == DEX_MAGIC and data[4:8] in DEX_VERSIONS


__all__ = ["DexError", "looks_like_dex", "merge_dexes", "parse_dex"]
