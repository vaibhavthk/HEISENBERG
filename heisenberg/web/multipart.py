"""Bounded multipart/form-data parser (web/multipart.py) - stdlib only.

``cgi`` is deprecated (removed in 3.13), so this is a small, explicit,
disk-backed parser:

* the request body is streamed to a temp file in bounded memory chunks
  (never the whole body in RAM);
* every part's payload is extracted to its own file by offset arithmetic
  over the raw body (again streamed);
* total size is capped (``max_bytes``) - oversize is a structured error,
  not an OOM;
* no eval, no shell, no path traversal: filenames are sanitised by the
  caller (the server).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_CHUNK = 256 * 1024
_MAX_HEADERS_BYTES = 64 * 1024


class MultipartError(ValueError):
    """Malformed multipart request (caller answers 400)."""


class PayloadTooLarge(MultipartError):
    """Request body above the configured cap (caller answers 413)."""


@dataclass(frozen=True)
class Part:
    name: str
    filename: str | None
    payload_path: Path
    size: int


def boundary_from_content_type(content_type: str) -> str:
    match = re.search(r'boundary="?([^";]+)"?', content_type or "")
    if not match:
        raise MultipartError("no boundary in Content-Type")
    token = match.group(1).strip()
    if not token or len(token) > 250:
        raise MultipartError("boundary token missing or absurdly long")
    return token


def parse(
    rfile,
    content_type: str,
    max_bytes: int,
    tmp_dir: Path,
    length: int | None = None,
) -> list[Part]:
    """Parse a multipart body off ``rfile`` into disk-backed parts.

    ``length`` is the declared Content-Length: the body is read in
    bounded pieces totalling EXACTLY that many bytes (reading a full
    chunk past the body end would block waiting for bytes the client
    never sends). When None, read until EOF (caller owns correctness).
    The raw body lives in one temp file, part payloads in extracted
    files (all under ``tmp_dir``). The raw body file is removed when
    done.
    """
    token = boundary_from_content_type(content_type)
    boundary = b"--" + token.encode("utf-8", "replace")

    tmp_dir.mkdir(parents=True, exist_ok=True)
    raw_path = tmp_dir / "request.raw"

    remaining = length if length is not None else float("inf")
    total = 0
    with raw_path.open("wb") as sink:
        while remaining > 0:
            want = min(_CHUNK, remaining)
            chunk = rfile.read(want)
            if not chunk:
                break
            total += len(chunk)
            remaining -= len(chunk)
            if total > max_bytes:
                raise PayloadTooLarge(f"body above {max_bytes} bytes")
            sink.write(chunk)

    try:
        return _split_parts(raw_path, boundary, tmp_dir)
    finally:
        try:
            raw_path.unlink()
        except OSError:
            pass


def _split_parts(raw_path: Path, boundary: bytes, tmp_dir: Path) -> list[Part]:
    """Split the raw body at boundary lines; extract each part to disk."""
    markers = _boundary_offsets(raw_path, boundary)
    if not markers:
        raise MultipartError("boundary marker not found in body")

    parts: list[Part] = []
    for index, start in enumerate(markers):
        end = markers[index + 1] if index + 1 < len(markers) else None
        headers_text, payload_start = _read_header_block(raw_path, start)
        disposition, name, filename = _parse_disposition(headers_text)
        if disposition is None:
            continue
        payload_end = (end - 2) if end is not None else _file_size(raw_path)
        payload_end = max(payload_start, payload_end)

        payload_path = tmp_dir / f"part-{index:03d}.bin"
        size = _copy_range(raw_path, payload_start, payload_end, payload_path)
        parts.append(Part(name=name, filename=filename, payload_path=payload_path, size=size))
    return parts


def _read_header_block(raw_path: Path, start: int) -> tuple[str, int]:
    """Read ONLY this part's header lines (until the blank line) + payload start."""
    lines: list[bytes] = []
    payload_start = start
    with raw_path.open("rb") as src:
        src.seek(start)
        src.readline(_MAX_HEADERS_BYTES)  # the boundary line itself
        for _ in range(64):  # a part header block is small; refuse absurd ones
            line = src.readline(_MAX_HEADERS_BYTES)
            if not line or not line.strip(b"\r\n"):
                break
            lines.append(line)
        payload_start = src.tell()
    return b"".join(lines).decode("utf-8", "replace"), payload_start


def _boundary_offsets(raw_path: Path, boundary: bytes) -> list[int]:
    """Absolute offsets of boundary lines (chunked scan, overlap-safe)."""
    offsets: list[int] = []
    overlap = len(boundary) + 4
    with raw_path.open("rb") as src:
        position = 0
        tail = b""
        while True:
            chunk = src.read(_CHUNK)
            if not chunk:
                break
            window = tail + chunk
            base = position - len(tail)
            search = 0
            while True:
                index = window.find(boundary, search)
                if index == -1:
                    break
                # boundary must start a line
                at_line_start = index == 0 or window[index - 1 : index] in (b"\n", b"\r")
                if at_line_start:
                    offsets.append(base + index)
                search = index + 1
            position += len(chunk)
            tail = window[-overlap:]
    return offsets


def _parse_disposition(headers_text: str) -> tuple[str | None, str, str | None]:
    """Parse the Content-Disposition header of ONE part's header block."""
    name = ""
    filename: str | None = None
    found = False
    for line in headers_text.splitlines():
        if line.lower().startswith("content-disposition:"):
            found = True
            for attribute in _split_attributes(line):
                key, _, value = attribute.partition("=")
                key = key.strip().lower()
                value = value.strip().strip('"')
                if key == "name":
                    name = value
                elif key == "filename":
                    filename = value
            break  # a header block holds exactly one disposition line
    if not found:
        return None, "", None
    return "form-data", name or "", filename or None


def _split_attributes(line: str) -> list[str]:
    """Split a Content-Disposition value on semicolons (outside quotes)."""
    out: list[str] = []
    buffer: list[str] = []
    in_quotes = False
    for char in line:
        if char == '"':
            in_quotes = not in_quotes
        if char == ";" and not in_quotes:
            out.append("".join(buffer))
            buffer = []
            continue
        buffer.append(char)
    if buffer:
        out.append("".join(buffer))
    return out


def _file_size(path: Path) -> int:
    with path.open("rb") as src:
        src.seek(0, 2)
        return src.tell()


def _copy_range(src_path: Path, start: int, end: int, dest: Path) -> int:
    """Stream-copy [start, end) bytes; returns the copied size."""
    if end <= start:
        dest.write_bytes(b"")
        return 0
    copied = 0
    with src_path.open("rb") as src, dest.open("wb") as sink:
        src.seek(start)
        remaining = end - start
        while remaining > 0:
            chunk = src.read(min(_CHUNK, remaining))
            if not chunk:
                break
            sink.write(chunk)
            copied += len(chunk)
            remaining -= len(chunk)
    return copied


def sanitize_filename(raw: str | None) -> str:
    """Reduce a client-supplied filename to a safe, flat, short name."""
    if not raw:
        return "upload.apk"
    base = raw.replace("\\", "/").split("/")[-1]
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base)[:180]
    return cleaned or "upload.apk"


__all__ = [
    "MultipartError",
    "PayloadTooLarge",
    "Part",
    "boundary_from_content_type",
    "parse",
    "sanitize_filename",
]
