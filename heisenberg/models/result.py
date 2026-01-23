"""Result dataclasses (models/result.py) - including the Evidence Tier ladder.

The Tier is the headline verdict. A verdict is a Tier plus findings, never a
score alone:

    4  Known harmful (signature / KEV match)
    3  Harmful behaviour demonstrated (verified source->sink path, no sanitiser)
    2  Built to evade inspection (packer, forged headers, anti-analysis)
    1  Nothing established (default)
    0  Could not be examined (parse failure / encrypted / unreadable)
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from heisenberg.models.component import (
    Component,
    DexInfo,
    Endpoint,
    ManifestInfo,
    Permission,
    Sdk,
    Secret,
    SignerInfo,
)
from heisenberg.models.evidence import EvidenceChain
from heisenberg.models.finding import Finding
from heisenberg.models.options import ScanOptions


class Tier(int, Enum):
    T0 = 0  # could not be examined
    T1 = 1  # nothing established
    T2 = 2  # built to evade inspection
    T3 = 3  # harmful behaviour demonstrated
    T4 = 4  # known harmful


TIER_LABELS: dict[Tier, str] = {
    Tier.T0: "could not be examined",
    Tier.T1: "nothing established",
    Tier.T2: "built to evade inspection",
    Tier.T3: "harmful behaviour demonstrated",
    Tier.T4: "known harmful",
}


@dataclass(frozen=True)
class ContainerInfo:
    """What core/container.py could establish about the file itself."""

    kind: str  # apk | aab | xapk | apkm | apks | zip | unknown | invalid
    magic: str | None = None  # e.g. "PK\\x03\\x04"
    size_bytes: int = 0
    entry_count: int | None = None
    has_manifest: bool | None = None  # AndroidManifest.xml present in the archive


@dataclass(frozen=True)
class GraphNode:
    """Entry-graph node: a manifest entry point (or the manifest root)."""

    node_id: str  # component name or "manifest"
    label: str
    kind: str  # activity | service | receiver | provider | manifest
    risk: str | None = None  # short risk annotation
    detail: str | None = None


@dataclass(frozen=True)
class GraphEdge:
    """Entry-graph edge (intent-filter / deep link -> component)."""

    source: str
    target: str
    label: str | None = None


@dataclass(frozen=True)
class EntryGraph:
    """Exported-component entry graph rendered by report/html (inline SVG)."""

    nodes: tuple[GraphNode, ...] = ()
    edges: tuple[GraphEdge, ...] = ()


@dataclass(frozen=True)
class EngineRunRecord:
    """One capability execution as recorded in the run manifest.

    ``stdout_excerpt`` / ``stderr_excerpt`` carry the (already redacted)
    captured tool output so "see run manifest" actually leads somewhere:
    live-firing against the real CLIs showed an engine error with no detail
    in the manifest is exactly the unexplainable answer this project exists
    to eliminate.
    """

    capability: str
    tool: str
    version: str | None
    licence: str
    argv: tuple[str, ...] = ()
    exit_code: int | None = None
    duration_ms: int = 0
    status: str = "unavailable"  # ok | unavailable | skipped | stub | error
    stdout_excerpt: str = ""
    stderr_excerpt: str = ""


@dataclass(frozen=True)
class LedgerEntry:
    capability: str
    status: str  # covered | partial | not_checked
    reason: str | None = None
    engines_tried: tuple[str, ...] = ()


@dataclass(frozen=True)
class CoverageLedger:
    """The honesty ledger: what was checked, what was partial, what was not."""

    entries: tuple[LedgerEntry, ...] = ()


@dataclass(frozen=True)
class MasvsControlResult:
    control_id: str  # e.g. MASVS-CRYPTO-1
    group: str  # e.g. CRYPTO
    status: str  # pass | fail | inconclusive
    evidence_id: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class MasvsReport:
    controls: tuple[MasvsControlResult, ...] = ()
    group: str | None = None  # None = all groups


@dataclass(frozen=True)
class DiffEntry:
    kind: str  # added | removed | changed
    section: str  # container | signer | manifest | permissions | sdk | native | finding
    key: str
    detail: str | None = None


@dataclass(frozen=True)
class DiffResult:
    old_path: str
    new_path: str
    old_sha256: str | None = None
    new_sha256: str | None = None
    old_tier: int | None = None
    new_tier: int | None = None
    entries: tuple[DiffEntry, ...] = ()


@dataclass(frozen=True)
class EnginePresence:
    """Doctor row: engine, licence, availability."""

    name: str
    capability: str
    licence: str
    available: bool = False
    version: str | None = None


@dataclass(frozen=True)
class DoctorReport:
    python_version: str
    heisenberg_version: str
    cache_dir: str
    mcp_deps_installed: bool = False
    engines: tuple[EnginePresence, ...] = ()
    # True when HEISENBERG_HIDE_ENGINES pins the zero-engine state:
    # "not installed" rows then mean "hidden", not "absent".
    engines_hidden: bool = False
    # Operator-fed enrichment datasets (CISAGov public data, offline imports):
    # None = never imported; counts describe the loaded snapshot/index.
    kev_entries: int | None = None
    kev_catalog_version: str | None = None
    kev_source: str | None = None
    vulnrichment_records: int | None = None
    epss_entries: int | None = None
    epss_model_version: str | None = None


@dataclass(frozen=True)
class RuleGenResult:
    """Output of the smali -> rebuild-proof-regex rule generator."""

    pattern: str
    self_test_matched_original: bool = False
    self_test_matched_renumbered: bool = False
    self_test_negative: bool = False


@dataclass(frozen=True)
class BaselineRecord:
    """A suppression accepted via `heisenberg baseline accept`."""

    finding_id: str
    reason: str
    accepted_at: str
    accepted_by: str = "cli"


@dataclass(frozen=True)
class RuleRate:
    """Measured fire rate of one rule over a labelled corpus.

    ``fires_on`` counts corpus apps where the rule fired at least once;
    ``corpus_size`` is the number of apps actually scanned. A rule with
    fires_on > 0 can never raise the Evidence Tier (the Tier Law).
    """

    rule_id: str
    fires_on: int = 0
    corpus_size: int = 0
    measured_at: str | None = None
    corpus_label: str | None = None


@dataclass(frozen=True)
class CorpusAppResult:
    """One corpus app's contribution to a measurement run."""

    sha256: str
    fired_rules: tuple[str, ...] = ()
    tier: int | None = None


@dataclass(frozen=True)
class CorpusMeasurement:
    """The outcome of one `heisenberg measure run` over a corpus directory."""

    label: str
    apps: tuple[CorpusAppResult, ...] = ()
    rates: tuple[RuleRate, ...] = ()
    measured_at: str | None = None
    note: str | None = None


@dataclass(frozen=True)
class ScanResult:
    """The single result object every adapter renders or pages."""

    run_id: str
    created_at: str  # ISO-8601 UTC
    path: str
    schema_version: int = 1
    sha256: str | None = None
    container: ContainerInfo | None = None
    package_name: str | None = None
    version_name: str | None = None
    version_code: int | None = None
    tier: Tier = Tier.T1
    tier_reason: str = ""
    findings: tuple[Finding, ...] = ()
    masvs: MasvsReport | None = None
    ledger: CoverageLedger = CoverageLedger()
    engines_used: tuple[EngineRunRecord, ...] = ()
    components: tuple[Component, ...] = ()
    permissions: tuple[Permission, ...] = ()
    sdks: tuple[Sdk, ...] = ()
    endpoints: tuple[Endpoint, ...] = ()
    secrets: tuple[Secret, ...] = ()
    evidence_chains: tuple[EvidenceChain, ...] = ()
    manifest: ManifestInfo | None = None
    signer: SignerInfo | None = None
    dex: DexInfo | None = None
    entry_graph: EntryGraph | None = None
    limits: tuple[str, ...] = ()
    options_echo: ScanOptions | None = None

    @property
    def input_error(self) -> bool:
        """True when the container itself could not be examined.

        Decided by core/container.py deterministically (invalid or unknown
        magic/extension), so the verdict - and therefore the CLI exit code
        mapped from it - is IDENTICAL with zero engines and with all twelve
        installed. Engine failures stay a separate exit-2 path.
        """
        return self.container is not None and self.container.kind in ("invalid", "unknown")

