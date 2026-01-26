"""Binary XML (AXML) parser (core/axml.py) - pure, in-process.

Android compiles AndroidManifest.xml (and res/xml/*) into binary XML:
a chunk stream with a leading string pool. This parser understands the
public chunk format (android.util chunk constants) far enough to recover
elements, attributes and values. It is read-only, allocation-light and
never executes anything.

Chunk reference (Android platform docs / aapt internals):
  RES_STRING_POOL_TYPE   0x0001
  RES_XML_TYPE           0x0003   (file header)
  RES_XML_START_NS       0x0100
  RES_XML_END_NS         0x0101
  RES_XML_START_ELEMENT  0x0102
  RES_XML_END_ELEMENT    0x0103
  RES_XML_CDATA          0x0104
  RES_XML_RESOURCE_MAP   0x0180
"""

from __future__ import annotations

from dataclasses import dataclass, field

_NO_INDEX = 0xFFFFFFFF

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_START_NS = 0x0100
RES_END_NS = 0x0101
RES_START_ELEMENT = 0x0102
RES_END_ELEMENT = 0x0103
RES_CDATA = 0x0104
RES_RESOURCE_MAP = 0x0180

# dataType values (android.util.TypedValue)
TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_BOOLEAN = 0x12


class AxmlError(ValueError):
    """Raised when the chunk stream is not parseable binary XML."""


@dataclass
class AxmlAttribute:
    namespace: str | None  # e.g. "http://schemas.android.com/apk/res/android"
    name: str  # local name, e.g. "name"
    raw_value: str | None  # string from the pool when present
    typed_value: str  # resolved display value ("true", "12", "@0x7f...", "text")

    @property
    def qualified(self) -> str:
        return f"android:{self.name}" if self.namespace and "res/android" in self.namespace else self.name


@dataclass
class AxmlElement:
    tag: str
    attrs: dict[str, AxmlAttribute] = field(default_factory=dict)
    children: list[AxmlElement] = field(default_factory=list)
    line_number: int = 0
    text: str | None = None  # CDATA inside

    def attr(self, name: str) -> str | None:
        hit = self.attrs.get(name)
        return hit.typed_value if hit else None

    def walk(self):
        yield self
        for child in self.children:
            yield from child.walk()


def _u16(data: bytes, off: int) -> int:
    return int.from_bytes(data[off : off + 2], "little")


def _u32(data: bytes, off: int) -> int:
    return int.from_bytes(data[off : off + 4], "little")


def _read_len8(data: bytes, off: int) -> tuple[int, int]:
    """UTF-8 string-pool length: 1 byte, or 2 when the high bit is set."""
    first = data[off]
    if first & 0x80:
        return ((first & 0x7F) << 8) | data[off + 1], off + 2
    return first, off + 1


def _read_len16(data: bytes, off: int) -> tuple[int, int]:
    """UTF-16 string-pool length: u16 (or 2 x u16 for >= 0x8000)."""
    value = _u16(data, off)
    if value & 0x8000:
        value = ((value & 0x7FFF) << 16) | _u16(data, off + 2)
        return value, off + 4
    return value, off + 2


def parse_string_pool(data: bytes, chunk_off: int) -> tuple[tuple[str, ...], int]:
    """Decode the string pool chunk at ``chunk_off``; returns (strings, end)."""
    if _u16(data, chunk_off) != RES_STRING_POOL:
        raise AxmlError("expected string pool chunk first")
    chunk_size = _u32(data, chunk_off + 4)
    string_count = _u32(data, chunk_off + 8)
    flags = _u32(data, chunk_off + 16)
    strings_start = _u32(data, chunk_off + 20)
    is_utf8 = bool(flags & 0x100)

    strings: list[str] = []
    for i in range(string_count):
        offset = _u32(data, chunk_off + 28 + 4 * i)
        pos = chunk_off + strings_start + offset
        if is_utf8:
            _, pos = _read_len8(data, pos)  # length in characters (skipped)
            byte_len, pos = _read_len8(data, pos)
            raw = data[pos : pos + byte_len]
            strings.append(raw.decode("utf-8", errors="replace"))
        else:
            char_len, pos = _read_len16(data, pos)
            raw = data[pos : pos + char_len * 2]
            strings.append(raw.decode("utf-16-le", errors="replace"))
    return tuple(strings), chunk_off + chunk_size


def _format_typed(data: bytes, attr_off: int, pool: tuple[str, ...]) -> str:
    raw_idx = _u32(data, attr_off + 8)
    if raw_idx != _NO_INDEX and raw_idx < len(pool):
        return pool[raw_idx]
    data_type = data[attr_off + 15]
    value = _u32(data, attr_off + 16)
    if data_type == TYPE_BOOLEAN:
        return "true" if value else "false"
    if data_type == TYPE_REFERENCE:
        return f"@0x{value:08x}"
    if data_type == TYPE_INT_HEX:
        return f"0x{value:x}"
    return str(value)


def parse_axml(data: bytes) -> AxmlElement | None:
    """Parse binary XML bytes into an element tree (root element).

    Returns the single root element (e.g. <manifest>), or None when the
    payload contains no start element. Raises AxmlError on a malformed
    stream - callers turn that into an honest ledger row.
    """
    if len(data) < 8:
        raise AxmlError("truncated AXML")
    file_type = _u16(data, 0)
    if file_type != RES_XML:
        raise AxmlError(f"not binary XML (first chunk type 0x{file_type:04x})")

    off = _u16(data, 2) or 8  # next chunk starts after the file header
    if off >= len(data):
        raise AxmlError("file header size out of bounds")

    pool: tuple[str, ...] = ()
    if _u16(data, off) == RES_STRING_POOL:
        pool, off = parse_string_pool(data, off)

    root: AxmlElement | None = None
    stack: list[AxmlElement] = []
    while off + 8 <= len(data):
        chunk_type = _u16(data, off)
        chunk_size = _u32(data, off + 4)
        if chunk_size < 8 or off + chunk_size > len(data):
            raise AxmlError(f"chunk 0x{chunk_type:04x} size out of bounds at {off}")
        if chunk_type == RES_START_ELEMENT:
            line = _u32(data, off + 8)
            name_idx = _u32(data, off + 20)
            attr_start = _u16(data, off + 24)  # offset from chunk start to attribute array
            attr_count = _u16(data, off + 28)
            element = AxmlElement(
                tag=pool[name_idx] if name_idx < len(pool) else f"@string{name_idx}",
                line_number=line,
            )
            for a in range(attr_count):
                attr_off = off + attr_start + a * 20
                if attr_off + 20 > off + chunk_size:
                    break  # tolerate truncated attribute blocks
                ns_idx = _u32(data, attr_off)
                name_i = _u32(data, attr_off + 4)
                if name_i >= len(pool):
                    continue
                namespace = pool[ns_idx] if ns_idx != _NO_INDEX and ns_idx < len(pool) else None
                element.attrs[pool[name_i]] = AxmlAttribute(
                    namespace=namespace,
                    name=pool[name_i],
                    raw_value=pool[_u32(data, attr_off + 8)] if _u32(data, attr_off + 8) != _NO_INDEX and _u32(data, attr_off + 8) < len(pool) else None,
                    typed_value=_format_typed(data, attr_off, pool),
                )
            if stack:
                stack[-1].children.append(element)
            elif root is None:
                root = element
            stack.append(element)
        elif chunk_type == RES_END_ELEMENT:
            if stack:
                stack.pop()
        elif chunk_type == RES_CDATA:
            if stack:
                idx = _u32(data, off + 8)
                stack[-1].text = pool[idx] if idx < len(pool) else None
        # namespace / resource-map chunks carry no element data
        off += chunk_size
    return root


def attr_line(element: AxmlElement, name: str) -> int:
    """Best-effort line for an attribute (start-element line, 1-based)."""
    return element.line_number or 0


__all__ = ["AxmlAttribute", "AxmlElement", "AxmlError", "parse_axml", "parse_string_pool"]
