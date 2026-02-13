"""FIRST EPSS scores (core/epss.py) - pure, no I/O.

The Exploit Prediction Scoring System (FIRST / epss.cyentia.com feed)
estimates, per CVE, the probability of exploitation in the wild within
~30 days. Heisenberg treats EPSS exactly like KEV: PRIORITISATION signal,
never Evidence-Tier evidence - a high score does not prove THIS app
embeds the vulnerable code path.

Feed shape (epss_scores-current.csv.gz):

    #model_version:v2026.06.15,score_date:2026-12-24T12:00:20Z
    cve,epss,percentile
    CVE-1999-0001,0.04753,0.92364
    ...

The snapshot is kept AS-DOWNLOADED (gz) in the cache; lookups are single
streaming passes over the decompressed text, so nothing large is ever
held in memory (the feed has ~430k rows).
"""

from __future__ import annotations

import gzip
import re
import zlib
from dataclasses import dataclass

_CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,7})", re.IGNORECASE)


@dataclass(frozen=True)
class EpssScore:
    """One CVE's EPSS score + percentile (strings exactly as the feed gives them)."""

    cve: str
    epss: str
    percentile: str

    def display(self) -> str:
        """'0.960 (percentile 0.999)' - rounded for display only."""
        try:
            epss = f"{float(self.epss):.3f}"
            pct = f"{float(self.percentile):.3f}"
        except (TypeError, ValueError):
            return f"EPSS {self.epss} (percentile {self.percentile})"
        return f"EPSS {epss} (percentile {pct})"


def decompress(raw: bytes) -> str:
    """gz magic -> decompress; anything else is treated as plain text.

    A corrupt or truncated gz NEVER raises: bad compressed data degrades
    to empty text, which downstream counts as zero rows - an import gets
    the structured 'parsed to zero rows' error, a scan-time lookup simply
    finds no scores. Verified by test_cisagov_integrations.py
    (corrupt-magic + truncated-stream cases).
    """
    if raw[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw).decode("utf-8", "replace")
        except (OSError, EOFError, zlib.error):
            # BadGzipFile (OSError), truncated stream (EOFError), bad deflate
            # (zlib.error) - a corrupt feed is data corruption, never a crash.
            return ""
    return raw.decode("utf-8", "replace")


def parse_header(text: str) -> dict[str, str]:
    """The '#model_version:...,score_date:...' header line as a dict."""
    for line in text.splitlines():
        if line.startswith("#"):
            out: dict[str, str] = {}
            for part in line.lstrip("#").split(","):
                key, _, value = part.partition(":")
                out[key.strip()] = value.strip()
            return out
        if line.strip():
            break
    return {}


def count_rows(text: str) -> int:
    """Data rows (cve,epss,percentile) - the honest entry count."""
    count = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("cve,"):
            continue
        if _CVE_RE.match(stripped):
            count += 1
    return count


def lookup(cve: str, text: str) -> EpssScore | None:
    """Stream the feed once for ONE cve (case-insensitive)."""
    wanted = cve.upper()
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("cve,"):
            continue
        parts = stripped.split(",")
        if len(parts) >= 3 and parts[0].upper() == wanted:
            return EpssScore(cve=parts[0], epss=parts[1], percentile=parts[2])
    return None


def lookup_many(cves: set[str], text: str) -> dict[str, EpssScore]:
    """One streaming pass for a whole set of CVEs (scan-time enrichment)."""
    wanted = {c.upper() for c in cves}
    out: dict[str, EpssScore] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("cve,"):
            continue
        parts = stripped.split(",")
        if len(parts) >= 3 and parts[0].upper() in wanted:
            out[parts[0].upper()] = EpssScore(
                cve=parts[0], epss=parts[1], percentile=parts[2]
            )
            if len(out) == len(wanted):
                break
    return out


def enrichment_note(score: EpssScore) -> str:
    """The honest caveat carried by every EPSS-enriched finding."""
    return (
        f"{score.display()} - FIRST EPSS estimate of exploitation "
        "probability over ~30 days; prioritisation, NOT proof this app "
        "executes the vulnerable path"
    )


def cve_in(text: str) -> str | None:
    """First CVE id inside any text (same helper shape as core/kev)."""
    match = _CVE_RE.search(text or "")
    return match.group(1).upper() if match else None


__all__ = [
    "EpssScore",
    "cve_in",
    "count_rows",
    "decompress",
    "enrichment_note",
    "lookup",
    "lookup_many",
    "parse_header",
]
