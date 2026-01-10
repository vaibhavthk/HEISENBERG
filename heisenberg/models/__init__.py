"""Shared dataclasses for every layer (models/).

Rules for this package (enforced by tests/test_layers.py):
  * stdlib imports ONLY (plus references to sibling modules inside models/);
  * never import anything from the rest of heisenberg;
  * no logic, no I/O, no printing - dumb data only.
"""

from heisenberg.models.component import Component, Endpoint, Permission, Sdk, Secret
from heisenberg.models.evidence import (
    Evidence,
    EvidenceChain,
    EvidenceLocation,
    EvidencePayload,
    EvidenceRef,
)
from heisenberg.models.finding import BaseRate, Confidence, Finding
from heisenberg.models.options import (
    DiffOptions,
    OutputFormat,
    ScanOptions,
    Severity,
)
from heisenberg.models.result import (
    BaselineRecord,
    ContainerInfo,
    CoverageLedger,
    DiffEntry,
    DiffResult,
    DoctorReport,
    EnginePresence,
    EngineRunRecord,
    LedgerEntry,
    MasvsControlResult,
    MasvsReport,
    RuleGenResult,
    ScanResult,
    Tier,
)

__all__ = [
    "BaselineRecord",
    "BaseRate",
    "Component",
    "Confidence",
    "ContainerInfo",
    "CoverageLedger",
    "DiffEntry",
    "DiffOptions",
    "DiffResult",
    "DoctorReport",
    "Endpoint",
    "EnginePresence",
    "EngineRunRecord",
    "Evidence",
    "EvidenceChain",
    "EvidenceLocation",
    "EvidencePayload",
    "EvidenceRef",
    "Finding",
    "LedgerEntry",
    "MasvsControlResult",
    "MasvsReport",
    "OutputFormat",
    "Permission",
    "RuleGenResult",
    "ScanOptions",
    "ScanResult",
    "Secret",
    "Severity",
    "Sdk",
    "Tier",
]
