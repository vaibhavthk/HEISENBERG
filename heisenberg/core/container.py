"""Container probing (core/container.py) - apk/aab/xapk/apkm/apks.

This is deliberately the ONLY file-reading logic in the skeleton: opening
the archive with the stdlib zipfile counts as "reading a path" and is
allowed in L1. No content analysis happens here.
"""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

from heisenberg.models.result import ContainerInfo

_ZIP_MAGIC = b"PK\x03\x04"

_KNOWN_EXTS = {
    ".apk": "apk",
    ".aab": "aab",
    ".xapk": "xapk",
    ".apkm": "apkm",
    ".apks": "apks",
}


def sha256_file(path: Path) -> str:
    """Deterministic digest used as the cache/workspace key."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def open_container(path: Path) -> ContainerInfo:
    """Identify the container format. Never raises on malformed input:
    a malformed archive is reported as kind='invalid' so the facade can
    answer with Tier 0 ("could not be examined") instead of crashing.
    """
    size = path.stat().st_size if path.exists() else 0
    try:
        with open(path, "rb") as handle:
            head = handle.read(4)
    except OSError:
        head = b""

    if not head:
        return ContainerInfo(kind="invalid", magic=None, size_bytes=size)

    expected = _KNOWN_EXTS.get(path.suffix.lower(), "zip")
    is_zip = head == _ZIP_MAGIC

    if not is_zip:
        # Not a ZIP-family container: it cannot be an APK-family package.
        kind = "invalid" if path.suffix.lower() in _KNOWN_EXTS else "unknown"
        return ContainerInfo(kind=kind, magic=head.hex(), size_bytes=size)

    entry_count: int | None = None
    has_manifest: bool | None = None
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            entry_count = len(names)
            has_manifest = "AndroidManifest.xml" in names
    except (zipfile.BadZipFile, OSError):
        return ContainerInfo(kind="invalid", magic=head.hex(), size_bytes=size)

    return ContainerInfo(
        kind=expected,
        magic=head.hex(),
        size_bytes=size,
        entry_count=entry_count,
        has_manifest=has_manifest,
    )
