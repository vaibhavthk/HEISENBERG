"""IoC hash scanning (core/ioc.py) - pure, no I/O beyond its arguments.

Matches computed file hashes against an OPERATOR-SUPPLIED indicator list
(md5 / sha1 / sha256, one per line, `#` comments, optional
``label=hash`` prefixes). The design borrows the dependency-free scanning
idea of cisagov/ioc-scanner (MIT) and keeps its honesty rule: NO hashes
are bundled - an indicator list is intelligence the operator owns, not
something this scanner invents (the ioc-scanner repo's embedded blob is
sample material, deliberately NOT imported).

Tier semantics (the Evidence-Tier ladder, applied to indicator matches):

  * whole-file hash match -> tier 4: the APK is byte-identical to a
    known-bad sample (THE signature match of the tier-4 definition);
  * embedded member match -> tier 2: a known-bad artifact rides inside
    the container (indication, not demonstrated behaviour);
  * no match -> tier 1 (nothing established) - never a "clean" claim
    beyond "not in this list".
"""

from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass

_HEX = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


@dataclass(frozen=True)
class IocIndicator:
    """One operator-supplied indicator."""

    alg: str  # md5 | sha1 | sha256 (lowercase)
    digest: str  # lowercase hex
    label: str  # "" or the name before '='


@dataclass(frozen=True)
class IocMatch:
    """One verified indicator hit."""

    alg: str
    digest: str
    label: str
    entry: str  # "" for the whole file, else the zip member name
    size: int


@dataclass(frozen=True)
class IocReport:
    """The scanner's honest answer."""

    path: str
    sha256: str
    indicators: int
    members_scanned: int
    matches: tuple[IocMatch, ...]
    tier: int
    reason: str

    @property
    def whole_file_hit(self) -> bool:
        return any(not m.entry for m in self.matches)


def parse_ioc_list(text: str) -> tuple[IocIndicator, ...]:
    """Parse an indicator list; malformed lines are skipped (never fatal)."""
    out: list[IocIndicator] = []
    seen: set[tuple[str, str]] = set()
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        label, _, hash_part = line.partition("=")
        candidate = hash_part if hash_part else line
        candidate = candidate.strip().lower()
        label = label.strip() if hash_part else ""
        if not _HEX.fullmatch(candidate):
            continue
        length = len(candidate)
        alg = {32: "md5", 40: "sha1", 64: "sha256"}[length]
        key = (alg, candidate)
        if key in seen:
            continue
        seen.add(key)
        out.append(IocIndicator(alg=alg, digest=candidate, label=label))
    return tuple(out)


def _digests(data: bytes) -> dict[str, str]:
    import hashlib

    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    for alg in (md5, sha1, sha256):
        alg.update(data)
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest(),
    }


def scan_bytes(data: bytes, indicators: tuple[IocIndicator, ...], *, entry: str = "") -> tuple[IocMatch, ...]:
    """Match one blob (whole file or member) against the indicators."""
    if not indicators:
        return ()
    wanted = {ind.digest for ind in indicators}
    computed = _digests(data)
    hits = [
        IocMatch(
            alg=alg,
            digest=computed[alg],
            label=next(ind.label for ind in indicators if ind.digest == computed[alg]),
            entry=entry,
            size=len(data),
        )
        for alg in ("md5", "sha1", "sha256")
        if computed[alg] in wanted
    ]
    return tuple(hits)


def scan_apk(path, indicators: tuple[IocIndicator, ...]) -> IocReport:
    """Scan an APK: the whole file + every member, hashed and matched."""
    import hashlib
    import pathlib

    apk = pathlib.Path(path)
    data = apk.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()

    matches: list[IocMatch] = list(scan_bytes(data, indicators))
    members = 0
    try:
        with zipfile.ZipFile(apk) as archive:
            for name in archive.namelist():
                members += 1
                try:
                    member = archive.read(name)
                except (KeyError, OSError, RuntimeError, NotImplementedError, ValueError):
                    continue
                matches.extend(scan_bytes(member, indicators, entry=name))
    except (zipfile.BadZipFile, OSError):
        pass

    deduped: dict[tuple[str, str, str], IocMatch] = {}
    for match in matches:
        deduped[(match.alg, match.digest, match.entry)] = match
    ordered = tuple(deduped[m] for m in sorted(deduped))

    if any(not m.entry for m in ordered):
        tier, reason = 4, "whole-file hash matches a known-bad indicator (signature match)"
    elif ordered:
        tier, reason = 2, "known-bad indicator matched an embedded artifact"
    else:
        tier, reason = 1, "no indicator matched (this list only - not a clean verdict)"

    return IocReport(
        path=str(apk),
        sha256=sha256,
        indicators=len(indicators),
        members_scanned=members,
        matches=ordered,
        tier=tier,
        reason=reason,
    )


__all__ = ["IocIndicator", "IocMatch", "IocReport", "parse_ioc_list", "scan_apk", "scan_bytes"]
