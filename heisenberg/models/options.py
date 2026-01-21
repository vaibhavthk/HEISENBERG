"""Scan, diff and output options (models/options.py).

Pure data. Every field is analysis policy that changes the *content* of a
scan, never its presentation. Presentation flags (``--show-base-rates``,
table widths, colours) stay in the CLI layer and never reach the core.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum


class OutputFormat(StrEnum):
    """Renderer selection. Renderers live in heisenberg/report/."""

    JSON = "json"
    SARIF = "sarif"
    HTML = "html"
    MARKDOWN = "markdown"
    CYCLONEDX = "cyclonedx"


class Severity(StrEnum):
    """Finding severity ladder used by the CI gate (``--fail-on``)."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.NONE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True, kw_only=True)
class ScanOptions:
    """Options accepted by the facade (api.scan / api.inspect_package).

    ``offline`` defaults to True: the scanner is fully offline by default
    and must remain so unless the caller explicitly opts out.
    """

    offline: bool = True
    fail_on: Severity | None = None
    min_tier: int | None = None
    masvs_group: str | None = None
    # 300s per engine invocation. MEASURED live: quark 26.12.1 needs ~147s
    # single-process on a real 9 MB DEX (its --multi-process mode crashes,
    # quark#upstream); 120s cut real runs off mid-rule. Users can still set
    # tighter budgets per call.
    engine_timeout_s: int = 300
    capabilities: frozenset[str] | None = None  # None = full capability set


@dataclass(frozen=True, kw_only=True)
class DiffOptions:
    """Options for api.diff."""

    ignore_findings: frozenset[str] = frozenset()
    include_ledger: bool = False


def normalise_capabilities(values: Iterable[str] | None) -> frozenset[str] | None:
    """Helper used by adapters to build ScanOptions.capabilities."""
    if values is None:
        return None
    return frozenset(v.strip() for v in values if v and v.strip())
