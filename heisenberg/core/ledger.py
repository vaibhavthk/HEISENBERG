"""Coverage Ledger (core/ledger.py) - the honesty bookkeeping.

The ledger enumerates EVERY analysis capability and states, per capability,
whether it was covered, partial or not checked - and why. "We could not
check X because engine Y is missing" is a first-class output, not an
absence of output.
"""

from __future__ import annotations

import dataclasses

from heisenberg.engines.registry import CAPABILITY_LABELS
from heisenberg.models.result import CoverageLedger, EngineRunRecord, LedgerEntry


@dataclasses.dataclass(frozen=True)
class CapabilitySpec:
    """One row of the full capability catalogue.

    ``engine_capability`` maps to engines/registry.py when the capability
    is engine-backed; in-process capabilities leave it None.
    """

    id: str
    label: str
    engine_capability: str | None = None
    always_runs: bool = False  # in-process check that always executes


# The full catalogue the ledger reports on. Engine-backed rows delegate to
# the registry contract; in-process rows are skeleton stubs until the
# legacy migration lands (docs/MIGRATION.md).
CAPABILITIES: tuple[CapabilitySpec, ...] = (
    CapabilitySpec("container.parse", "Container format probe", always_runs=True),
    CapabilitySpec("integrity.checks", "Forged ZIP/AXML header indicators"),
    CapabilitySpec("identity.signer", "Signer certificates (v1/v2/v3, in-process)"),
    CapabilitySpec("identity.reference_key", "Reference-key / repackaging identity"),
    CapabilitySpec("triage.packers", "Packer triage", engine_capability="packer.identify"),
    CapabilitySpec("decompile.java", "DEX -> Java decompilation", engine_capability="java.decompile"),
    CapabilitySpec("smali.extract", "Smali + resource extraction", engine_capability="smali.extract"),
    CapabilitySpec("manifest.components", "Manifest components + export reasons"),
    CapabilitySpec("permissions.declared_vs_used", "Declared vs actually-used permissions"),
    CapabilitySpec("network.config", "NSC / cleartext / pinning"),
    CapabilitySpec("webview.config", "WebView + JS bridge configuration"),
    CapabilitySpec("crypto.checks", "Algorithms, modes, key sources"),
    CapabilitySpec("storage.checks", "SharedPrefs / DB / files / external storage"),
    CapabilitySpec("secrets.detect", "Secret candidates (redacted)", engine_capability="secrets.detect"),
    CapabilitySpec("endpoints.extract", "URL / host / IP extraction"),
    CapabilitySpec("components.exported", "Exported components + deep links"),
    CapabilitySpec("sdk.inventory", "SDK inventory + trackers"),
    CapabilitySpec("cve.scan", "CVE + EPSS / KEV", engine_capability="cve.scan"),
    CapabilitySpec("sbom.generate", "CycloneDX SBOM", engine_capability="sbom.generate"),
    CapabilitySpec("native.hardening", "ELF hardening (PIE/RELRO/NX/canary)"),
    CapabilitySpec("native.capabilities", "Native capability analysis", engine_capability="native.capabilities"),
    CapabilitySpec("native.strings", "Native obfuscated strings", engine_capability="native.strings"),
    CapabilitySpec("taint.trace", "Source -> sink taint tracing", engine_capability="taint.rules"),
    CapabilitySpec("taint.dataflow", "Interprocedural source->sink dataflow (SootUp)", engine_capability="taint.dataflow"),
    CapabilitySpec("behaviour.rules", "Behavioural rules", engine_capability="behaviour.rules"),
    CapabilitySpec("il2cpp.analysis", "IL2CPP / Unity metadata recovery"),
    CapabilitySpec("privacy.map", "Privacy leak map"),
    CapabilitySpec("masvs.audit", "MASVS 24-control audit"),
    CapabilitySpec("threat.model", "STRIDE threat model from entry points"),
    CapabilitySpec("evidence.verify", "Evidence chain verification", always_runs=True),
)

_CAPABILITY_IDS = frozenset(spec.id for spec in CAPABILITIES)


def _first_signal(text: str, limit: int = 110) -> str:
    """First non-empty, signal-bearing line of an engine excerpt, truncated.

    The ledger reason must stay one table row: we take the first line that
    is not blank, strip the common log prefixes (ERROR/WARN level tags) and
    cap the length. The excerpts arriving here are already facade-redacted.
    """
    for line in (text or "").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        for prefix in ("ERROR - ", "ERROR ", "WARN - ", "WARN "):
            stripped = stripped.removeprefix(prefix)
        stripped = stripped.strip()
        if stripped:
            return (stripped[: limit - 3] + "...") if len(stripped) > limit else stripped
    return ""


def capability_ids() -> tuple[str, ...]:
    return tuple(spec.id for spec in CAPABILITIES)


def is_known(capability_id: str) -> bool:
    return capability_id in _CAPABILITY_IDS


def build_ledger(
    run_records: tuple[EngineRunRecord, ...],
    in_process_status: dict[str, tuple[str, str | None]] | None = None,
    selected: frozenset[str] | None = None,
) -> CoverageLedger:
    """Assemble the ledger from engine run records + in-process statuses.

    ``in_process_status`` maps capability id -> (status, reason) for
    in-process rows. Rows not mentioned default to not_checked with the
    skeleton-phase reason.
    """
    records_by_capability = {rec.capability: rec for rec in run_records}
    in_process = in_process_status or {}

    entries: list[LedgerEntry] = []
    for spec in CAPABILITIES:
        if selected is not None and spec.id not in selected:
            continue

        if spec.id in in_process:
            status, reason = in_process[spec.id]
            entries.append(LedgerEntry(capability=spec.id, status=status, reason=reason))
            continue

        if spec.engine_capability is not None:
            record = records_by_capability.get(spec.id)
            if record is None:
                entries.append(
                    LedgerEntry(
                        capability=spec.id,
                        status="not_checked",
                        reason=f"engine contract '{spec.engine_capability}' produced no record",
                    )
                )
                continue
            if record.status == "ok":
                entries.append(LedgerEntry(capability=spec.id, status="covered", reason=None))
            elif record.status == "unavailable":
                entries.append(
                    LedgerEntry(
                        capability=spec.id,
                        status="not_checked",
                        reason=record.version or f"engine unavailable: {record.tool}",
                        engines_tried=(record.tool,),
                    )
                )
            elif record.status == "skipped":
                entries.append(
                    LedgerEntry(
                        capability=spec.id,
                        status="not_checked",
                        reason=(
                            f"engine '{record.tool}' installed but prerequisites unmet"
                            + (f": {_first_signal(record.stderr_excerpt)}" if record.stderr_excerpt else " (see run manifest)")
                        ),
                        engines_tried=(record.tool,),
                    )
                )
            elif record.status == "stub":
                entries.append(
                    LedgerEntry(
                        capability=spec.id,
                        status="not_checked",
                        reason=f"engine adapter '{record.tool}' is a skeleton stub (docs/MIGRATION.md)",
                        engines_tried=(record.tool,),
                    )
                )
            else:  # error
                entries.append(
                    LedgerEntry(
                        capability=spec.id,
                        status="partial",
                        reason=(
                            f"engine error in {record.tool}"
                            + (f": {_first_signal(record.stderr_excerpt or record.stdout_excerpt)}" if (record.stderr_excerpt or record.stdout_excerpt) else ": see run manifest")
                        ),
                        engines_tried=(record.tool,),
                    )
                )
            continue

        # In-process row without an explicit status: skeleton stub.
        entries.append(
            LedgerEntry(
                capability=spec.id,
                status="not_checked",
                reason="analysis pending: in-process capability is a skeleton stub (docs/MIGRATION.md)",
            )
        )

    return CoverageLedger(entries=tuple(entries))


def summary(ledger: CoverageLedger) -> dict[str, int]:
    """Counts by status (renderers/agents use this; models stay dumb)."""
    counts = {"covered": 0, "partial": 0, "not_checked": 0}
    for entry in ledger.entries:
        counts[entry.status] = counts.get(entry.status, 0) + 1
    return counts


def gaps(ledger: CoverageLedger) -> tuple[str, ...]:
    """Capability ids that were not fully checked - the honesty list."""
    return tuple(entry.capability for entry in ledger.entries if entry.status != "covered")


__all__ = [
    "CAPABILITIES",
    "CAPABILITY_LABELS",
    "CapabilitySpec",
    "build_ledger",
    "capability_ids",
    "gaps",
    "is_known",
    "summary",
]
