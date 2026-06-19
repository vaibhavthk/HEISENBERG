"""THE FACADE (heisenberg/api.py) - Layer 3, the only public entry point.

Every adapter (CLI, MCP, future web) goes through these functions and
nothing else. The facade owns: the workspace/cache dir (keyed by APK
sha256 + options hash), the run manifest, engine discovery, progress
callbacks, artifact materialisation (evidence dumps), evidence-chain
verification and result caching. It returns dataclasses only - never
rendered strings, never prints, never exits.

Import law (enforced by tests/test_layers.py): this module imports
models/, core/, engines/ and report/ ONLY - never cli/ or mcp/.
"""

from __future__ import annotations

import dataclasses
import datetime as _dt
import importlib.util
import json
import os
import platform
import time
import uuid
import zipfile
from collections.abc import Callable, Iterable
from pathlib import Path

from heisenberg import __version__
from heisenberg.core import container as core_container
from heisenberg.core import correlate as core_correlate
from heisenberg.core import endpoints as core_endpoints
from heisenberg.core import identity as core_identity
from heisenberg.core import integrity as core_integrity
from heisenberg.core import ledger as core_ledger
from heisenberg.core import manifest as core_manifest
from heisenberg.core import masvs as core_masvs
from heisenberg.core import privacy as core_privacy
from heisenberg.core import sbom as core_sbom
from heisenberg.core import secrets as core_secrets
from heisenberg.core import threat as core_threat
from heisenberg.core import tier as core_tier
from heisenberg.core import triage as core_triage
from heisenberg.core.dex import DexError, merge_dexes, parse_dex
from heisenberg.core.rules import engine as rule_engine
from heisenberg.core.rules import loader as rule_loader
from heisenberg.core.rules import rates as rule_rates
from heisenberg.core.rules import rulegen as core_rulegen
from heisenberg.engines import registry
from heisenberg.models.component import DexInfo, ManifestInfo, Permission, SignerInfo
from heisenberg.models.evidence import EvidenceChain, EvidencePayload
from heisenberg.models.finding import Finding
from heisenberg.models.options import ScanOptions
from heisenberg.models.result import (
    BaselineRecord,
    CorpusAppResult,
    CorpusMeasurement,
    DiffEntry,
    DiffResult,
    DoctorReport,
    EnginePresence,
    EngineRunRecord,
    LedgerEntry,
    MasvsReport,
    RuleGenResult,
    RuleRate,
    ScanResult,
    Tier,
)
from heisenberg.report import jsonr

ProgressFn = Callable[[str, float], None]

_LIMITS: tuple[str, ...] = (
    "static analysis only - the sample was never executed",
    "no dynamic or runtime behaviour was observed or implied",
    "in-process surface analysis: call-graph, control-flow and payload semantics need engine-backed deep passes",
    "signature cryptographic validity is not verified in-process (structure only)",
)


class HeisenbergError(Exception):
    """Structured facade error. Adapters map this to exit code 2."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class UsageError(HeisenbergError):
    def __init__(self, message: str) -> None:
        super().__init__("usage", message)


# --------------------------------------------------------------------------
# workspace / cache ownership
# --------------------------------------------------------------------------


def cache_root() -> Path:
    """Cache root. ``HEISENBERG_CACHE`` env var wins (tests set it)."""
    env = os.environ.get("HEISENBERG_CACHE")
    if env:
        return Path(env)
    return Path.home() / ".cache" / "heisenberg"


def _utcnow() -> str:
    return _dt.datetime.now(_dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _workspace(path: Path, digest: str, options: ScanOptions, mode: str) -> Path:
    """Cache identity = file digest + options + ENGINE AVAILABILITY MODE +
    AVAILABLE-ENGINE SET + DATASET state.

    The deterministic-mode pins (``HEISENBERG_HIDE_ENGINES`` /
    ``HEISENBERG_ENGINES_ALLOW``) change what a scan CAN run, the
    AVAILABLE-ENGINE SET changes what it WILL run (installing or removing
    any specialist engine must never serve a result cached under the old
    set), and the enrichment datasets (KEV / vulnrichment / EPSS) change
    what its CVE findings carry - all must be part of the cache identity.
    Tests, goldens and CI pin the zero-engine state; users scan unpinned:
    their caches never mix.
    """
    pinned = "hidden" if _engines_hidden_mode() else "live"
    engines = _engine_set_fingerprint()
    datasets = _dataset_fingerprint()
    root = cache_root() / digest[:16] / f"{mode}-{pinned}-{engines}-{datasets}-{jsonr.options_hash(options)[:16]}"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _engine_set_fingerprint() -> str:
    """Short identity of the CURRENTLY available engine set (names only).

    Installing or removing any specialist engine changes this value, so a
    cached result is automatically invalidated the moment the engine
    environment changes - users never need to clear the cache by hand.
    Names only (no version probes): ``available()`` is a cheap ``which`` /
    import-spec check, so scans stay fast; a version-only upgrade still
    re-runs because its artifacts are overwritten in the same workspace.
    """
    import hashlib

    names = sorted(engine.name for engine in registry.all_engines() if engine.available())
    if not names:
        return "noengines"
    return "e" + hashlib.sha256(",".join(names).encode()).hexdigest()[:12]


def _dataset_fingerprint() -> str:
    """Short identity of the imported enrichment datasets (stat-based).

    Changes whenever a dataset file is imported/replaced - which is exactly
    when cached CVE enrichments must be invalidated. No file -> 'nods'.
    """
    import hashlib

    parts: list[str] = []
    for name in ("kev.json", "vulnrichment.json", "epss.csv.gz"):
        target = cache_root() / name
        try:
            stat = target.stat()
            parts.append(f"{name}:{stat.st_size}:{stat.st_mtime_ns}")
        except OSError:
            continue
    if not parts:
        return "nods"
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:8]


def _write_dump(workspace: Path, rel: str, lines: Iterable[str]) -> Path:
    """Materialise an evidence artifact inside the workspace."""
    target = workspace / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def _load_cached(workspace: Path) -> ScanResult | None:
    cached = workspace / "result.json"
    if not cached.exists():
        return None
    try:
        return jsonr.scan_result_from_json(cached.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _persist(workspace: Path, result: ScanResult, manifest: dict) -> None:
    """Cache write failures never fail the scan."""
    try:
        (workspace / "result.json").write_text(jsonr.render(result), encoding="utf-8")
        (workspace / "run_manifest.json").write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    except OSError:
        pass


def _persist_evidence_index(workspace: Path, chains: tuple[EvidenceChain, ...]) -> None:
    """Merge this run's evidence chains into the shared evidence index.

    Each entry records the workspace root so api.evidence() can page the
    artifact content back without the caller knowing internal paths.
    """
    index = cache_root() / "evidence-index.json"
    data: dict = {}
    try:
        if index.exists():
            data = json.loads(index.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    for chain in chains:
        data[chain.evidence_id] = jsonr.to_dict(chain)
        data[chain.evidence_id]["parent_id"] = None
        data[chain.evidence_id]["workspace"] = str(workspace)
    try:
        index.parent.mkdir(parents=True, exist_ok=True)
        index.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass


# --------------------------------------------------------------------------
# structured engine orchestration (missing engines degrade, never crash)
# --------------------------------------------------------------------------


def _run_engine_capability(
    capability_id: str,
    engine_capability: str,
    path: Path,
    workspace: Path,
    options: ScanOptions,
) -> EngineRunRecord:
    resolved = registry.resolve(engine_capability)
    if isinstance(resolved, registry.EngineUnavailable):
        return EngineRunRecord(
            capability=capability_id,
            tool=",".join(resolved.tried) if resolved.tried else "none",
            version=None,
            licence="unknown",
            status="unavailable",
            duration_ms=0,
        )
    engine = resolved
    started = time.time()
    try:
        result = engine.run(path, workspace, options)
    except NotImplementedError:  # legacy stub - honest degradation, not a crash.
        return EngineRunRecord(
            capability=capability_id,
            tool=engine.name,
            version=_safe_engine_text(engine.version()),
            licence=engine.licence,
            status="stub",
            duration_ms=0,
        )
    except Exception:  # noqa: BLE001 - engine errors are recorded, not fatal
        return EngineRunRecord(
            capability=capability_id,
            tool=engine.name,
            version=_safe_engine_text(engine.version()),
            licence=engine.licence,
            status="error",
            duration_ms=int((time.time() - started) * 1000),
        )
    return EngineRunRecord(
        capability=capability_id,
        tool=engine.name,
        version=_safe_engine_text(engine.version()),
        licence=engine.licence,
        argv=result.argv,
        exit_code=result.exit_code,
        duration_ms=result.duration_ms,
        status=result.status,  # ok | skipped | error - the adapter's verdict
        # Redacted excerpts: free text that came OUT of an engine never
        # enters the manifest unmasked (redaction by design).
        stdout_excerpt=_safe_engine_text(result.stdout_excerpt) or "",
        stderr_excerpt=_safe_engine_text(result.stderr_excerpt) or "",
    )


def _safe_engine_text(raw: str | None) -> str | None:
    """Redact secret-shaped content in free text that came OUT of an engine.

    The version banner an engine prints is engine-controlled text: the
    facade never lets it into a result unmasked (redaction by design).
    """
    if not raw:
        return raw
    redacted = _redact_line(raw)
    return redacted or None


# --------------------------------------------------------------------------
# the in-process pipeline (pure core modules orchestrated here)
# --------------------------------------------------------------------------


def _trimmed_dex(dex: DexInfo) -> DexInfo:
    """Result-safe surface: full pools live in workspace dumps, not in JSON.

    Secret-shaped strings are replaced by a type tag + fingerprint before
    they reach any renderer (redaction by design). Evidence verification
    still runs against the raw dump on disk, never against this view.
    """
    if dex is None or dex.parse_status not in ("parsed", "partial"):
        return dex
    from heisenberg.core import secrets as core_secrets

    redacted: list[str] = []
    for s in dex.strings[:200]:
        for secret_type, _title, _severity, pattern in core_secrets._PATTERNS:
            if pattern.search(s):
                redacted.append(f"[REDACTED:{secret_type}]")
                break
        else:
            redacted.append(s)
    return dataclasses.replace(
        dex,
        strings=tuple(redacted),
        types=dex.types[:300],
        method_refs=dex.method_refs[:200],
        field_refs=dex.field_refs[:100],
    )


def _read_zip(path: Path) -> tuple[dict[str, bytes], list[str]]:
    """Read all members as bytes. Returns ({}, []) when unreadable."""
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            members = {name: archive.read(name) for name in names}
        return members, names
    except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError, ValueError):
        return {}, []


def _dex_entries(members: dict[str, bytes]) -> list[tuple[str, bytes]]:
    """classes*.dex members in deterministic order (dex backoff indices last)."""
    def order(name: str) -> tuple[int, str]:
        stem = name.removeprefix("classes")
        if stem == ".dex":
            return (0, name)
        if stem.endswith(".dex") and stem[:-4].isdigit():
            return (int(stem[:-4]), name)
        return (99, name)

    entries = [(n, members[n]) for n in members if n.startswith("classes") and n.endswith(".dex")]
    return sorted(entries, key=lambda pair: order(pair[0]))


class _Pipeline:  # noqa: PLR0904 - orchestration is the facade's job
    """Holds one scan's intermediates while stages fill the ScanResult."""

    def __init__(self, target: Path, workspace: Path, options: ScanOptions) -> None:
        self.target = target
        self.workspace = workspace
        self.options = options
        self.members: dict[str, bytes] = {}
        self.names: list[str] = []
        self.findings: list[Finding] = []
        self.components: tuple = ()
        self.permissions: tuple[Permission, ...] = ()
        self.sdk_inventory: tuple = ()
        self.endpoints: tuple = ()
        self.cleartext: tuple = ()
        self.secrets: tuple = ()
        self.manifest_info = ManifestInfo(parse_status="missing")
        self.signer = SignerInfo()
        self.dex = DexInfo(parse_status="missing")
        self.entry_graph = None
        self.chains: list[EvidenceChain] = []
        self.privacy_ok = False

    # -- stages ------------------------------------------------------------
    def stage_integrity(self) -> None:
        zip_ok = bool(self.members) or zipfile.is_zipfile(self.target)
        if not zip_ok:
            self.members = {}
            self.names = []
            return
        findings, lines = core_integrity.analyse(self.target, self.names)
        if lines:
            _write_dump(self.workspace, core_integrity.EVIDENCE_ARTIFACT, lines)
        self.findings.extend(findings)
        findings2, lines2 = core_integrity.content_magics(
            self.target,
            self.members.get("AndroidManifest.xml", b"")[:4] or None,
            [(n, self.members[n][:8]) for n, _ in _dex_entries(self.members)],
        )
        if lines2:
            _write_dump(self.workspace, "integrity/magics.dump.txt", lines2)
        self.findings.extend(findings2)

    def stage_manifest(self) -> None:
        raw = self.members.get("AndroidManifest.xml")
        analysis = core_manifest.analyse(raw)
        self.manifest_info = analysis.info
        self.components = analysis.components
        self.permissions = analysis.permissions
        if analysis.dump_lines:
            _write_dump(self.workspace, "axml/AndroidManifest.dump.txt", analysis.dump_lines)
        self._manifest_index = analysis.dump_attr_index

    def stage_identity(self) -> None:
        if not self.members and not zipfile.is_zipfile(self.target):
            self.signer = SignerInfo(scheme="mixed")
            return
        read_member = lambda name: self.members.get(name, b"")  # noqa: E731
        findings, signer, lines = core_identity.analyse(self.target, self.names, read_member)
        if lines:
            _write_dump(self.workspace, core_identity.DUMP_ARTIFACT, lines)
        self.findings.extend(findings)
        self.signer = signer

    def stage_dex(self) -> None:
        entries = _dex_entries(self.members)
        parsed = []
        for name, payload in entries:
            try:
                parsed.append(parse_dex(payload))
            except (DexError, ValueError, IndexError):
                continue
        if parsed:
            self.dex = merge_dexes(parsed)
        if self.dex.parse_status in ("parsed", "partial"):
            _write_dump(self.workspace, "dex/classes.dex.strings.txt", self.dex.strings)
            _write_dump(
                self.workspace,
                "dex/classes.dex.refs.txt",
                list(self.dex.types) + list(self.dex.method_refs),
            )

    def stage_surface(self) -> None:
        dex_ok = self.dex.parse_status in ("parsed", "partial")
        if dex_ok:
            secret_scan = core_secrets.scan_strings(self.dex.strings)
            if secret_scan.dump_lines:
                _write_dump(self.workspace, core_secrets.DUMP_ARTIFACT, secret_scan.dump_lines)
            self.secrets = secret_scan.secrets
            self.findings.extend(secret_scan.findings)

            endpoint_surface = core_endpoints.extract(self.dex.strings)
            self.endpoints = endpoint_surface.endpoints
            self.cleartext = endpoint_surface.cleartext

            privacy_scan = core_privacy.analyse(
                self.permissions, self.dex.types, self.dex.strings, self.dex.method_refs
            )
            if privacy_scan.dump_lines:
                _write_dump(self.workspace, core_privacy.DUMP_ARTIFACT, privacy_scan.dump_lines)
            self.permissions = privacy_scan.permissions
            self.sdk_inventory = privacy_scan.sdk_inventory
            self.findings.extend(privacy_scan.findings)
            over_requested = any(f.rule == "HBS-PERM-DECLARED-NOT-USED" for f in privacy_scan.findings)
            self.privacy_ok = privacy_scan.permissions and not over_requested

            triage = core_triage.analyse(
                tuple(self.names), self.dex.strings, self.dex.types, self.dex.dex_count
            )
            if triage.dump_lines:
                _write_dump(self.workspace, core_triage.DUMP_ARTIFACT, triage.dump_lines)
            self.findings.extend(triage.findings)

            sbom_seed = core_sbom.seed_from_types(self.dex.types, privacy_scan.sdk_inventory)
            # Merge: fingerprint inventory (tracker flags) first, then seed
            # namespaces not already represented.
            covered = {s.name.lower() for s in privacy_scan.sdk_inventory}
            merged = list(privacy_scan.sdk_inventory)
            for sdk in sbom_seed.components:
                if sdk.name.lower() not in covered:
                    merged.append(sdk)
            self.sdk_inventory = tuple(merged)

        threat = core_threat.analyse(
            self.components,
            self.manifest_info.package,
            self.manifest_info.debuggable,
            self.manifest_info.allow_backup,
            getattr(self, "_manifest_index", None),
        )
        if threat.dump_lines:
            _write_dump(self.workspace, core_threat.DUMP_ARTIFACT, threat.dump_lines)
        self.findings.extend(threat.findings)
        self.entry_graph = threat.entry_graph

    def stage_rules(self) -> None:
        try:
            specs = rule_loader.load_rules_dir(rule_engine.rules_dir_default())
        except rule_loader.RuleLoadError:
            return
        specs = _apply_measured_rates(specs)
        facts = rule_engine.Facts(
            strings=self.dex.strings,
            methods=self.dex.method_refs,
            types=self.dex.types,
            manifest=self.manifest_info,
            dex_ok=self.dex.parse_status in ("parsed", "partial"),
        )
        self.findings.extend(rule_engine.evaluate(specs, facts))

    def stage_engine_findings(self, records: list[EngineRunRecord]) -> None:
        """Turn engine run records into findings with verifiable evidence.

        Reads each successful engine's raw artifact (already written into
        the workspace by the adapter), parses it with the pure core
        harvest module, then materialises the normalised (masked) dump the
        findings cite - so evidence verification re-reads exactly the line
        the finding claims.

        Engine findings then get the MEASURED base rate attached when the
        rule was measured on a corpus (``heisenberg measure run --engines``)
        - so the Tier Law binds them too: an engine rule that fired on
        legitimate apps can never raise the Evidence Tier, INCLUDING the
        SootUp taint-path rules.
        """
        from heisenberg.core import engine_findings as core_engine_findings

        for record in records:
            if record.status != "ok":
                continue
            artifact = self.workspace / "engines" / record.tool / "stdout.raw.txt"
            try:
                raw = artifact.read_text(encoding="utf-8", errors="replace")
            except OSError:
                # androguard writes surface.txt, jadx writes sources/ - tools
                # whose signal is not a findings.txt dump; no harvest needed.
                continue
            harvest = core_engine_findings.parse(record.tool, raw)
            if not harvest.dump_lines:
                continue
            _write_dump(
                self.workspace, f"engines/{record.tool}/findings.txt", list(harvest.dump_lines)
            )
            self.findings.extend(_attach_measured_rates(tuple(harvest.findings)))

    def stage_evidence(self) -> tuple[tuple[Finding, ...], list[EvidenceChain]]:
        findings = core_correlate.finalise(self.findings)
        verified: list[Finding] = []
        chains: list[EvidenceChain] = []
        stamp = _utcnow()
        for finding in findings:
            ok = _verify_finding(finding, self.workspace)
            if ok:
                verified.append(dataclasses.replace(finding, verified=True, verified_at=stamp))
            else:
                verified.append(
                    dataclasses.replace(
                        finding,
                        verified=False,
                        limits=(finding.limits or "") + " | evidence re-verification failed (artifact or line moved)",
                    )
                )
            chains.append(
                EvidenceChain(
                    evidence_id=f"ev-{finding.id.lower()}",
                    artifact=finding.evidence.artifact if finding.evidence else "",
                    finding_id=finding.id,
                    entity=finding.evidence.entity if finding.evidence else None,
                    location=finding.evidence.location if finding.evidence else None,
                    snippet_hash=finding.evidence.snippet_hash if finding.evidence else None,
                    verified=ok,
                    verified_at=stamp if ok else None,
                )
            )
        return tuple(verified), chains


def _verify_finding(finding: Finding, workspace: Path) -> bool:
    from heisenberg.core import evidence as core_evidence

    try:
        return core_evidence.verify(finding, workspace)
    except (OSError, ValueError):
        return False


def _in_process_statuses(p: _Pipeline, info) -> dict[str, tuple[str, str | None]]:
    """Statuses for the IN-PROCESS (non-engine) capability rows only."""
    zip_ok = info.kind not in ("invalid", "unknown")
    manifest_ok = p.manifest_info.parse_status == "parsed"
    dex_ok = p.dex.parse_status in ("parsed", "partial")

    def status(flag: bool, reason: str) -> tuple[str, str | None]:
        return ("covered", None) if flag else ("not_checked", reason)

    native_libs = _native_libs(p)
    return {
        "container.parse": status(zip_ok, f"container kind: {info.kind}"),
        "integrity.checks": status(zip_ok, "archive unreadable"),
        "identity.signer": status(zip_ok, "archive unreadable"),
        "identity.reference_key": status(
            bool(p.signer.reference_key), "no signer certificate recovered"
        ),
        "manifest.components": status(
            manifest_ok, f"AndroidManifest.xml {p.manifest_info.parse_status}"
        ),
        "permissions.declared_vs_used": status(
            manifest_ok and dex_ok, "needs a parsed manifest AND a parsed DEX surface"
        ),
        "network.config": status(manifest_ok or dex_ok, "needs manifest or DEX surface"),
        "webview.config": status(dex_ok, "needs a parsed DEX surface"),
        "crypto.checks": status(dex_ok, "needs a parsed DEX surface"),
        "storage.checks": status(dex_ok, "needs a parsed DEX surface"),
        "endpoints.extract": status(dex_ok, "needs a parsed DEX surface"),
        "components.exported": status(manifest_ok, "needs a parsed manifest"),
        "sdk.inventory": status(dex_ok, "needs a parsed DEX surface"),
        "il2cpp.analysis": status(not _looks_il2cpp(p), "il2cpp payload detected - engine required"),
        "privacy.map": status(manifest_ok and dex_ok, "needs manifest + DEX surface"),
        "masvs.audit": ("covered", None),
        "threat.model": status(manifest_ok, "needs a parsed manifest"),
        "evidence.verify": ("covered", "verified against materialised artifacts"),
        "native.hardening": (
            ("not_checked", "native libraries present - capa/floss engine required")
            if native_libs
            else ("covered", "no native libraries present")
        ),
    }


def _engine_fallback_adjust(ledger_entries: tuple[LedgerEntry, ...], p: _Pipeline) -> tuple[LedgerEntry, ...]:
    """Engine-backed rows where an in-process fallback still delivered coverage.

    The ledger never lies about engines: these rows stay "not_checked" for
    the ENGINE contribution; the fallback note records what WAS covered
    in-process so the row becomes "covered (in-process fallback)".
    """
    zip_ok = bool(p.members)
    dex_ok = p.dex.parse_status in ("parsed", "partial")
    notes = {
        "triage.packers": (
            zip_ok,
            "covered by the in-process fingerprint (APKiD refines when installed)",
        ),
        "secrets.detect": (
            dex_ok,
            "covered by the in-process DEX string-pool scan (resources scan needs trufflehog)",
        ),
        "sbom.generate": (
            dex_ok,
            "covered by the in-process namespace seed (syft refines when installed)",
        ),
    }
    out: list[LedgerEntry] = []
    for entry in ledger_entries:
        upgrade = notes.get(entry.capability)
        if upgrade and entry.status == "not_checked" and upgrade[0]:
            out.append(
                LedgerEntry(
                    capability=entry.capability,
                    status="covered",
                    reason=upgrade[1],
                    engines_tried=entry.engines_tried,
                )
            )
        else:
            out.append(entry)
    return tuple(out)


def _looks_il2cpp(p: _Pipeline) -> bool:
    names = "\n".join(p.names)
    return "libil2cpp" in names or "global-metadata" in names or "Il2Cpp" in "\n".join(p.dex.strings[:2000])


def _native_libs(p: _Pipeline) -> list[str]:
    return [n for n in p.names if n.startswith("lib/") and n.endswith(".so")]


# --------------------------------------------------------------------------
# public facade surface
# --------------------------------------------------------------------------


def inspect_package(path, *, options: ScanOptions) -> ScanResult:
    """Quick structural pass: container probe + digest + honest ledger.

    Deliberately skips engine execution and deep analysis; run ``scan``
    for the full pipeline.
    """
    target = _resolve_path(path)
    digest = core_container.sha256_file(target)
    info = core_container.open_container(target)
    workspace = _workspace(target, digest, options, mode="inspect")

    cached = _load_cached(workspace)
    if cached is not None:
        return cached

    if info.kind in ("invalid", "unknown"):
        tier, tier_reason = Tier.T0, "container could not be examined"
    else:
        tier, tier_reason = Tier.T1, "nothing established (inspect pass: no deep analysis run)"

    in_process: dict[str, tuple[str, str | None]] = {}
    for spec in core_ledger.CAPABILITIES:
        if spec.id == "container.parse":
            covered = info.kind not in ("invalid", "unknown")
            in_process[spec.id] = (
                "covered" if covered else "not_checked",
                None if covered else f"container kind: {info.kind}",
            )
        elif spec.id == "evidence.verify":
            in_process[spec.id] = ("covered", "inspect pass: no findings, nothing to verify")
        else:
            in_process[spec.id] = (
                "not_checked",
                "inspect pass: run heisenberg scan for full analysis",
            )

    result = ScanResult(
        run_id=uuid.uuid4().hex,
        created_at=_utcnow(),
        path=str(target),
        sha256=digest,
        container=info,
        tier=tier,
        tier_reason=tier_reason,
        ledger=core_ledger.build_ledger((), in_process, options.capabilities),
        engines_used=(),
        limits=_LIMITS,
        options_echo=options,
    )
    _persist(workspace, result, {"mode": "inspect", "heisenberg": __version__})
    return result


def scan(
    path,
    *,
    options: ScanOptions,
    progress: ProgressFn | None = None,
) -> ScanResult:
    """Full deterministic scan.

    Degrades gracefully: a missing engine is a ledger row, never a crash.
    An engine ERROR is recorded and surfaces as exit code 2 via the CLI
    gate (an engine failure must never look like "clean").
    """
    target = _resolve_path(path)
    if progress:
        progress("hashing", 0.02)
    digest = core_container.sha256_file(target)
    workspace = _workspace(target, digest, options, mode="scan")

    cached = _load_cached(workspace)
    if cached is not None:
        # Baselines are honoured even on cache hits: suppression is scan-time
        # policy, not part of the cache identity.
        cached = _apply_baselines(cached)
        if progress:
            progress("cache-hit", 1.0)
        return cached

    if progress:
        progress("container", 0.05)
    info = core_container.open_container(target)

    pipeline = _Pipeline(target, workspace, options)
    if info.kind not in ("invalid", "unknown"):
        if progress:
            progress("unzipping", 0.08)
        pipeline.members, pipeline.names = _read_zip(target)

    if progress:
        progress("integrity", 0.12)
    pipeline.stage_integrity()

    if progress:
        progress("manifest", 0.2)
    pipeline.stage_manifest()

    if progress:
        progress("identity", 0.28)
    pipeline.stage_identity()

    if progress:
        progress("dex", 0.36)
    pipeline.stage_dex()

    if progress:
        progress("surface", 0.44)
    pipeline.stage_surface()

    if progress:
        progress("rules", 0.52)
    pipeline.stage_rules()

    records: list[EngineRunRecord] = []
    engine_specs = [spec for spec in core_ledger.CAPABILITIES if spec.engine_capability]
    total = max(1, len(engine_specs))
    for i, spec in enumerate(engine_specs):
        if options.capabilities is not None and spec.id not in options.capabilities:
            continue
        if progress:
            progress(f"engine:{spec.id}", 0.55 + 0.35 * i / total)
        records.append(
            _run_engine_capability(spec.id, spec.engine_capability, target, workspace, options)
        )

    if progress:
        progress("engine-harvest", 0.9)
    pipeline.stage_engine_findings(records)
    _apply_cve_enrichment(pipeline)  # KEV/vulnrichment context on CVE findings

    if progress:
        progress("correlate", 0.92)
    findings, chains = pipeline.stage_evidence()
    findings = _apply_baselines(findings)
    _persist_evidence_index(workspace, tuple(chains))

    if progress:
        progress("masvs", 0.94)
    masvs_report = core_masvs.evaluate(
        findings,
        options.masvs_group,
        manifest_info=pipeline.manifest_info,
        cleartext_count=len(pipeline.cleartext),
        privacy_ok=pipeline.privacy_ok,
    )

    if progress:
        progress("tier", 0.96)
    if info.kind in ("invalid", "unknown"):
        tier, tier_reason = core_tier.floor(False, "container could not be examined")
    else:
        tier, tier_reason = core_tier.evaluate(findings)

    if progress:
        progress("done", 1.0)
    in_process = _in_process_statuses(pipeline, info)
    ledger = core_ledger.build_ledger(tuple(records), in_process, options.capabilities)
    ledger = dataclasses.replace(
        ledger, entries=_engine_fallback_adjust(ledger.entries, pipeline)
    )
    result = ScanResult(
        run_id=uuid.uuid4().hex,
        created_at=_utcnow(),
        path=str(target),
        sha256=digest,
        container=info,
        package_name=pipeline.manifest_info.package,
        version_name=pipeline.manifest_info.version_name,
        version_code=pipeline.manifest_info.version_code,
        tier=tier,
        tier_reason=tier_reason,
        findings=findings,
        masvs=masvs_report,
        ledger=ledger,
        engines_used=tuple(records),
        components=pipeline.components,
        permissions=pipeline.permissions,
        sdks=pipeline.sdk_inventory,
        endpoints=pipeline.endpoints,
        secrets=pipeline.secrets,
        manifest=pipeline.manifest_info,
        signer=pipeline.signer,
        dex=_trimmed_dex(pipeline.dex),
        entry_graph=pipeline.entry_graph,
        evidence_chains=tuple(chains),
        limits=_LIMITS,
        options_echo=options,
    )
    _persist(
        workspace,
        result,
        {
            "mode": "scan",
            "heisenberg": __version__,
            "run_id": result.run_id,
            "stages": ["integrity", "manifest", "identity", "dex", "surface", "rules", "engines", "evidence", "masvs", "tier"],
            "engine_runs": jsonr.to_dict(tuple(records)),
        },
    )
    return result


def masvs(path, *, group: str | None, options: ScanOptions) -> MasvsReport:
    """MASVS 24-control report from the scan evidence.

    No control is claimed pass without verification evidence; controls
    without coverage stay INCONCLUSIVE (never a silent PASS).
    """
    target = _resolve_path(path)
    result = scan(target, options=dataclasses.replace(options, masvs_group=group))
    return result.masvs or core_masvs.inconclusive_report(group)


def diff(old, new, *, options: ScanOptions) -> DiffResult:
    """Deterministic delta between two packages (scan-level comparison)."""
    old_path = _resolve_path(old)
    new_path = _resolve_path(new)
    old_result = scan(old_path, options=options)
    new_result = scan(new_path, options=options)

    entries: list[DiffEntry] = []
    if old_result.sha256 != new_result.sha256:
        entries.append(
            DiffEntry("changed", "container", "sha256", f"{old_result.sha256} -> {new_result.sha256}")
        )
    if old_result.container and new_result.container:
        if old_result.container.kind != new_result.container.kind:
            entries.append(
                DiffEntry(
                    "changed", "container", "kind",
                    f"{old_result.container.kind} -> {new_result.container.kind}",
                )
            )
        if old_result.container.entry_count != new_result.container.entry_count:
            entries.append(
                DiffEntry(
                    "changed", "container", "entry_count",
                    f"{old_result.container.entry_count} -> {new_result.container.entry_count}",
                )
            )
    if old_result.signer and new_result.signer:
        if old_result.signer.reference_key != new_result.signer.reference_key:
            entries.append(
                DiffEntry(
                    "changed", "signer", "reference_key",
                    f"{old_result.signer.reference_key} -> {new_result.signer.reference_key}",
                )
            )
        if old_result.signer.scheme != new_result.signer.scheme:
            entries.append(
                DiffEntry(
                    "changed", "signer", "scheme",
                    f"{old_result.signer.scheme} -> {new_result.signer.scheme}",
                )
            )
    for label, old_field, new_field in (
        ("package_name", old_result.package_name, new_result.package_name),
        ("version_name", old_result.version_name, new_result.version_name),
        ("version_code", old_result.version_code, new_result.version_code),
    ):
        if old_field != new_field:
            entries.append(DiffEntry("changed", "manifest", label, f"{old_field} -> {new_field}"))

    old_perms = {p.name for p in old_result.permissions}
    new_perms = {p.name for p in new_result.permissions}
    for name in sorted(old_perms - new_perms):
        entries.append(DiffEntry("removed", "permissions", name))
    for name in sorted(new_perms - old_perms):
        entries.append(DiffEntry("added", "permissions", name))

    old_components = {c.name for c in old_result.components}
    new_components = {c.name for c in new_result.components}
    for name in sorted(old_components - new_components):
        entries.append(DiffEntry("removed", "components", name))
    for name in sorted(new_components - old_components):
        entries.append(DiffEntry("added", "components", name))

    old_endpoints = {e.raw for e in old_result.endpoints}
    new_endpoints = {e.raw for e in new_result.endpoints}
    for raw in sorted(old_endpoints - new_endpoints):
        entries.append(DiffEntry("removed", "endpoints", raw))
    for raw in sorted(new_endpoints - old_endpoints):
        entries.append(DiffEntry("added", "endpoints", raw))

    if old_result.tier != new_result.tier:
        entries.append(
            DiffEntry("changed", "verdict", "tier", f"{old_result.tier.value} -> {new_result.tier.value}")
        )

    old_ids = {f.id for f in old_result.findings}
    new_ids = {f.id for f in new_result.findings}
    for finding_id in sorted(old_ids - new_ids):
        entries.append(DiffEntry("removed", "finding", finding_id))
    for finding_id in sorted(new_ids - old_ids):
        entries.append(DiffEntry("added", "finding", finding_id))

    return DiffResult(
        old_path=str(old_path),
        new_path=str(new_path),
        old_sha256=old_result.sha256,
        new_sha256=new_result.sha256,
        old_tier=old_result.tier.value,
        new_tier=new_result.tier.value,
        entries=tuple(entries),
    )


def evidence(
    evidence_id: str, *, root: Path, parent_id: str | None = None
) -> EvidencePayload:
    """Paged evidence detail. Summary-first responses point here."""
    index = cache_root() / "evidence-index.json"
    if not index.exists():
        return EvidencePayload(
            evidence_id=evidence_id,
            found=False,
            reason="no evidence has been produced yet (no findings recorded)",
        )
    try:
        entries = json.loads(index.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return EvidencePayload(
            evidence_id=evidence_id, found=False, reason="evidence index unreadable"
        )
    hit = entries.get(evidence_id)
    if hit is None:
        return EvidencePayload(
            evidence_id=evidence_id,
            found=False,
            reason=f"unknown evidence id: {evidence_id}",
        )
    if parent_id is not None and hit.get("parent_id") != parent_id:
        return EvidencePayload(
            evidence_id=evidence_id,
            found=False,
            reason=f"evidence {evidence_id} is not a child of {parent_id}",
        )
    chain = jsonr.from_dict(EvidenceChain, hit)
    artifact_root = Path(hit.get("workspace") or root or "")
    sections = _evidence_sections(chain, artifact_root)
    return EvidencePayload(
        evidence_id=evidence_id,
        found=True,
        evidence=chain,
        sections=sections,
    )


def _redact_line(line: str) -> str:
    """Redact secret-shaped content in a paged evidence line (display only)."""
    from heisenberg.core import secrets as core_secrets

    redacted = line
    for secret_type, _title, _severity, pattern in core_secrets._PATTERNS:
        match = pattern.search(redacted)
        if match:
            redacted = pattern.sub(f"[REDACTED:{secret_type}]", redacted)
    return redacted


def _evidence_sections(chain: EvidenceChain, root: Path) -> tuple[tuple[str, str], ...]:
    """Read back the cited artifact region (paginated, redaction-safe)."""
    if not root or not chain.artifact:
        return ()
    artifact = (Path(root) / chain.artifact).resolve()
    try:
        artifact.relative_to(Path(root).resolve())
    except ValueError:
        return (("error", "artifact outside the workspace root"),)
    if not artifact.is_file():
        return (("error", f"artifact missing: {chain.artifact}"),)
    lines = artifact.read_text(encoding="utf-8", errors="replace").splitlines()
    if chain.location and chain.location.line:
        index = chain.location.line - 1
        window = lines[max(0, index - 2) : index + 3]
        return (("context", "\n".join(_redact_line(line) for line in window)),)
    return (("content", "\n".join(_redact_line(line) for line in lines[:40])),)


def _spec_finds(name: str) -> bool:
    """find_spec that survives a hostile/broken meta_path finder."""
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError, ModuleNotFoundError):
        return False


def _engines_hidden_mode() -> bool:
    """True when the deterministic zero-engine pin is active."""
    from heisenberg.engines.base import _engines_hidden

    return _engines_hidden("__doctor__")


def capability_scope(
    *, engines: bool = True,
) -> tuple[str, ...]:
    """Capability ids the caller may select (facade-level, no core import).

    ``engines=False`` returns the in-process capability ids only - the
    scope the measure harness uses with ``--no-engines``. The CLI layer
    never imports core directly (Import Law); it asks the facade.
    """
    return tuple(
        spec.id
        for spec in core_ledger.CAPABILITIES
        if engines or spec.engine_capability is None
    )


def capability_known(capability_id: str) -> bool:
    """True when the id is a real ledger capability (facade-level check)."""
    return core_ledger.is_known(capability_id)


def doctor() -> DoctorReport:
    """Engine presence, versions, licences, cache dir, MCP deps."""
    presences: list[EnginePresence] = []
    for engine in registry.all_engines():
        available = engine.available()
        presences.append(
            EnginePresence(
                name=engine.name,
                capability=engine.capability,
                licence=engine.licence,
                available=available,
                version=_safe_engine_text(engine.version()) if available else None,
            )
        )
    kev = kev_snapshot()
    vulnrich = vulnrichment_records()
    epss_info = epss_snapshot_info()
    return DoctorReport(
        python_version=platform.python_version(),
        heisenberg_version=__version__,
        cache_dir=str(cache_root()),
        mcp_deps_installed=_spec_finds("fastmcp"),
        engines=tuple(presences),
        engines_hidden=_engines_hidden_mode(),
        kev_entries=len(kev) if kev is not None else None,
        kev_catalog_version=kev.catalog_version if kev is not None else None,
        kev_source=kev.source if kev is not None else None,
        vulnrichment_records=len(vulnrich) if vulnrich is not None else None,
        epss_entries=epss_info["entries"] if epss_info is not None else None,
        epss_model_version=epss_info.get("model_version") if epss_info is not None else None,
    )


def rulegen(smali_fragment: str, *, options: ScanOptions | None = None) -> RuleGenResult:
    """Smali -> rebuild-proof regex with a built-in match/no-match self-test."""
    return core_rulegen.smali_to_pattern(smali_fragment)


def baseline_accept(finding_id: str, *, reason: str, accepted_by: str = "cli") -> BaselineRecord:
    """Record a suppression with justification; scan() honours it."""
    record = BaselineRecord(
        finding_id=finding_id,
        reason=reason,
        accepted_at=_utcnow(),
        accepted_by=accepted_by,
    )
    path = cache_root() / "baselines.json"
    try:
        existing: dict = {}
        if path.exists():
            existing = json.loads(path.read_text(encoding="utf-8"))
        existing[finding_id] = jsonr.to_dict(record)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(existing, indent=2, ensure_ascii=False), encoding="utf-8")
    except (OSError, ValueError) as exc:
        raise HeisenbergError("baseline-write", f"could not persist baseline: {exc}") from exc
    return record


def baseline_list() -> tuple[BaselineRecord, ...]:
    path = cache_root() / "baselines.json"
    if not path.exists():
        return ()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HeisenbergError("baseline-read", f"baseline store unreadable: {exc}") from exc
    records = [
        BaselineRecord(
            finding_id=item["finding_id"],
            reason=item["reason"],
            accepted_at=item["accepted_at"],
            accepted_by=item.get("accepted_by", "cli"),
        )
        for item in data.values()
    ]
    return tuple(records)


def _apply_baselines(findings: object) -> object:
    """Honour baseline suppressions (findings stay visible but flagged).

    Accepts a findings tuple or a whole ScanResult (cache hits re-apply
    baselines without invalidating the cache).
    """
    from heisenberg.models.result import ScanResult as _ScanResult

    if isinstance(findings, _ScanResult):
        return dataclasses.replace(findings, findings=_apply_baselines(findings.findings))
    findings = tuple(findings)  # type: ignore[arg-type]
    path = cache_root() / "baselines.json"
    if not path.exists() or not findings:
        return findings
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return findings
    out = []
    for finding in findings:
        if finding.id in data:
            out.append(
                dataclasses.replace(
                    finding,
                    suppressed=True,
                    suppression_reason=data[finding.id].get("reason", "baseline"),
                )
            )
        else:
            out.append(finding)
    return tuple(out)


def _apply_measured_rates(specs: tuple) -> tuple:
    """Overlay the persisted measured base rates onto loaded rule specs.

    The measurement harness (``heisenberg measure run``) persists
    ``base-rates.json`` in the cache; a rule measured there carries its
    real rate, everything else stays honestly ``None``.
    """
    path = cache_root() / "base-rates.json"
    if not path.exists():
        return specs
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return specs
    rates = {
        rule_id: RuleRate(
            rule_id=rule_id,
            fires_on=int(entry.get("fires_on", 0)),
            corpus_size=int(entry.get("corpus_size", 0)),
            measured_at=entry.get("measured_at"),
            corpus_label=entry.get("corpus_label"),
        )
        for rule_id, entry in data.get("rates", {}).items()
        if isinstance(entry, dict)
    }
    return rule_rates.apply_overlay(specs, rates)


def _load_measured_rates() -> dict[str, RuleRate]:
    """The persisted measurement overlay as {rule_id: rate} ({} when none)."""
    path = cache_root() / "base-rates.json"
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {
        rule_id: RuleRate(
            rule_id=rule_id,
            fires_on=int(entry.get("fires_on", 0)),
            corpus_size=int(entry.get("corpus_size", 0)),
            measured_at=entry.get("measured_at"),
            corpus_label=entry.get("corpus_label"),
        )
        for rule_id, entry in data.get("rates", {}).items()
        if isinstance(entry, dict)
    }


def _attach_measured_rates(findings: tuple) -> tuple:
    """Attach measured base rates to ENGINE findings (rule-id keyed).

    Engine findings are born ``base_rate=None`` ("never measured"). When the
    measurement harness DID measure their rule (``measure run --engines``),
    the measured rate is attached here - so the Tier Law binds engine rules
    exactly like in-process rules: a rule that fired on N legitimate corpus
    apps can never raise the Evidence Tier. This is what keeps the SootUp
    tier-3 taint paths honest: a path shape that fires on clean apps is a
    measured liar, however solver-verified the dataflow itself was.
    """
    rates = _load_measured_rates()
    if not rates:
        return findings
    from heisenberg.models.finding import BaseRate

    out = []
    for finding in findings:
        rate = rates.get(finding.rule)
        if rate is None or rate.corpus_size <= 0:
            out.append(finding)
            continue
        out.append(
            dataclasses.replace(
                finding,
                base_rate=BaseRate(
                    fires_on=rate.fires_on,
                    corpus_size=rate.corpus_size,
                    measured_at=rate.measured_at,
                    note=(
                        f"measured on corpus '{rate.corpus_label}' "
                        f"({rate.fires_on}/{rate.corpus_size} apps)"
                    ),
                ),
            )
        )
    return tuple(out)


def measure_corpus(
    paths,
    *,
    label: str,
    options: ScanOptions | None = None,
    progress: ProgressFn | None = None,
    merge: bool = False,
) -> CorpusMeasurement:
    """Scan a corpus of APKs and measure per-rule fire rates.

    The corpus should be apps KNOWN to be legitimate (Play Store clean
    downloads, internal builds) - the rate then reads as "how often this
    rule fires on apps we trust", i.e. the rule's measured false-positive
    rate. Deterministic order (sorted by path); every app runs through
    the same cached scan pipeline.

    ``merge=True`` keeps the rates of rules the previous measurement
    recorded (multi-scope corpora: the fast in-process scope over the
    whole corpus, then an engine-scoped pass over a sample). A rule
    measured in BOTH passes carries the newest measurement - each rate
    stays the honest statistic of its own scope.
    """
    targets = [Path(p) for p in sorted(paths) if Path(p).is_file()]
    if not targets:
        raise UsageError("corpus is empty: no scannable files found")
    scan_options = options or ScanOptions()

    apps: list[CorpusAppResult] = []
    for index, target in enumerate(targets):
        if progress:
            progress(f"measure:{target.name}", index / len(targets))
        result = scan(target, options=scan_options)
        apps.append(
            CorpusAppResult(
                sha256=result.sha256 or "",
                fired_rules=tuple(sorted({f.rule for f in result.findings if not f.suppressed})),
                tier=result.tier.value,
            )
        )

    measurement = rule_rates.aggregate(
        tuple(apps),
        label=label,
        measured_at=_utcnow(),
        note=(
            f"{len(targets)} apps scanned; rates = fraction of corpus apps "
            "where the rule fired (measured false-positive rate)"
        ),
    )

    # Persist the overlay the rules engine will apply from now on.
    path = cache_root() / "base-rates.json"
    merged: dict[str, dict] = {}
    if merge and path.exists():
        try:
            previous = json.loads(path.read_text(encoding="utf-8"))
            merged = {
                str(rule_id): dict(entry)
                for rule_id, entry in previous.get("rates", {}).items()
                if isinstance(entry, dict)
            }
        except (OSError, ValueError):
            merged = {}
    fresh = {
        rate.rule_id: {
            "fires_on": rate.fires_on,
            "corpus_size": rate.corpus_size,
            "measured_at": rate.measured_at,
            "corpus_label": rate.corpus_label,
        }
        for rate in measurement.rates
    }
    if merge:
        # Largest corpus wins for a rule measured in both passes: a 13-app
        # engine-scoped sample must not dilute a 130-app in-process rate
        # (each rate stays the statistic of ITS OWN, larger corpus).
        for rule_id, entry in merged.items():
            fresh_entry = fresh.get(rule_id)
            if fresh_entry is None:
                fresh[rule_id] = entry
            elif int(entry.get("corpus_size", 0)) > int(fresh_entry.get("corpus_size", 0)):
                fresh[rule_id] = entry
    payload = {
        "label": label,
        "measured_at": measurement.measured_at,
        "rates": fresh,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError as exc:
        raise HeisenbergError("measure-write", f"could not persist base rates: {exc}") from exc
    return measurement


def base_rate_report() -> CorpusMeasurement | None:
    """Read the persisted measurement overlay (None when never measured)."""
    path = cache_root() / "base-rates.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HeisenbergError("measure-read", f"base-rate store unreadable: {exc}") from exc
    rates = tuple(
        RuleRate(
            rule_id=rule_id,
            fires_on=int(entry.get("fires_on", 0)),
            corpus_size=int(entry.get("corpus_size", 0)),
            measured_at=entry.get("measured_at"),
            corpus_label=entry.get("corpus_label"),
        )
        for rule_id, entry in sorted(data.get("rates", {}).items())
        if isinstance(entry, dict)
    )
    return CorpusMeasurement(
        label=str(data.get("label", "corpus")),
        rates=rates,
        measured_at=data.get("measured_at"),
        note=data.get("note"),
    )


def recent_runs(limit: int = 25) -> tuple[dict, ...]:
    """Most recent cached scans (sha, package, tier, path) for adapters.

    The facade owns the cache, so it answers "what has been scanned"
    without any adapter walking the cache tree itself.
    """
    root = cache_root()
    if not root.is_dir():
        return ()
    seen: dict[str, dict] = {}
    try:
        digests = [p for p in root.iterdir() if p.is_dir() and len(p.name) >= 16]
    except OSError:
        return ()
    for digest_dir in digests:
        try:
            candidates = sorted(digest_dir.rglob("result.json"), key=lambda p: p.stat().st_mtime)
        except OSError:
            continue
        if not candidates:
            continue
        result_file = candidates[-1]
        try:
            result = jsonr.scan_result_from_json(result_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        seen[result.sha256] = {
            "sha256": result.sha256,
            "path": result.path,
            "package_name": result.package_name,
            "tier": result.tier.value if result.tier else None,
            "findings": len(result.findings),
            "created_at": result.created_at,
            "workspace": str(result_file.parent),
        }
    ordered = sorted(seen.values(), key=lambda item: str(item.get("created_at")), reverse=True)
    return tuple(ordered[:limit])


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _resolve_path(path) -> Path:
    target = Path(path)
    if not target.exists():
        raise UsageError(f"no such file: {target}")
    if target.is_dir():
        raise UsageError(f"path is a directory: {target} (expected an APK file)")
    return target


# --------------------------------------------------------------------------
# CISAGov enrichment datasets (kev-data, vulnrichment) + IoC hash scanning
# --------------------------------------------------------------------------


def kev_update(snapshot_text: str, *, source: str = "local-file") -> dict:
    """Import a KEV snapshot (raw JSON text) into the cache - fully offline.

    The network fetch is the CLI layer's job (``heisenberg kev update``);
    this facade step only parses + persists what it was handed.
    """
    from heisenberg.core import kev as core_kev

    if not snapshot_text or not snapshot_text.strip():
        raise HeisenbergError("kev-update", "empty KEV document")

    snapshot = core_kev.load(snapshot_text, source=source)
    if not snapshot.entries:
        raise HeisenbergError("kev-update", "KEV document parsed to zero entries (bad shape?)")
    path = cache_root() / "kev.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(snapshot_text, encoding="utf-8")
    except OSError as exc:
        raise HeisenbergError("kev-write", f"could not persist the snapshot: {exc}") from exc
    return {
        "entries": len(snapshot),
        "catalog_version": snapshot.catalog_version,
        "date_released": snapshot.date_released,
        "source": source,
        "path": str(path),
    }


def kev_snapshot() -> object | None:
    """The persisted KEV snapshot (None when never imported)."""
    from heisenberg.core import kev as core_kev

    path = cache_root() / "kev.json"
    if not path.exists():
        return None
    try:
        return core_kev.load(path.read_text(encoding="utf-8"), source=str(path))
    except OSError:
        return None


def kev_match(cve: str) -> dict | None:
    """Quick CLI/MCP lookup of one CVE in the imported snapshot."""
    snapshot = kev_snapshot()
    if snapshot is None:
        raise UsageError("no KEV snapshot: run `heisenberg kev update` (or kev import FILE)")
    entry = snapshot.match(cve)
    if entry is None:
        return None
    return {
        "cve": entry.cve,
        "vendor": entry.vendor,
        "product": entry.product,
        "date_added": entry.date_added,
        "due_date": entry.due_date,
        "ransomware_use": entry.ransomware_use,
        "vulnerability_name": entry.vulnerability_name,
        "required_action": entry.required_action[:300],
    }


def vulnrichment_import(checkout: Path) -> dict:
    """Import a local cisagov/vulnrichment checkout into the cache index."""
    from heisenberg.core import vulnrichment as core_vulnrich

    root = Path(checkout)
    if not root.is_dir():
        raise UsageError(f"not a directory: {root} (clone github.com/cisagov/vulnrichment)")
    records: dict[str, core_vulnrich.VulnrichmentRecord] = {}
    for json_file in sorted(root.rglob("*.json")):
        if json_file.stat().st_size > 512 * 1024:
            continue  # schema files and other bulk; CVE records are small
        try:
            text = json_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        record = core_vulnrich.parse_record(text)
        if record is not None:
            records[record.cve] = record
    if not records:
        raise UsageError(f"no vulnrichment records parsed under {root}")
    path = cache_root() / "vulnrichment.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(core_vulnrich.to_index(records), encoding="utf-8")
    except OSError as exc:
        raise HeisenbergError("vulnrichment-write", f"could not persist the index: {exc}") from exc
    return {"records": len(records), "path": str(path)}


def vulnrichment_records() -> dict | None:
    """The persisted vulnrichment index (None when never imported)."""
    from heisenberg.core import vulnrichment as core_vulnrich

    path = cache_root() / "vulnrichment.json"
    if not path.exists():
        return None
    try:
        return core_vulnrich.parse_index(path.read_text(encoding="utf-8"))
    except OSError:
        return None


def epss_update(raw: bytes | str, *, source: str = "local-file") -> dict:
    """Import the FIRST EPSS feed into the cache - fully offline.

    ``raw`` is the feed as downloaded (gz or plain CSV text); the CLI layer
    owns the network fetch. Persisted AS-IS (``epss.csv.gz``) plus a small
    meta record; lookups are streaming passes at scan time.
    """
    from heisenberg.core import epss as core_epss

    if isinstance(raw, str):
        raw_bytes, text = raw.encode("utf-8"), raw
    else:
        raw_bytes, text = raw, core_epss.decompress(raw)
    header = core_epss.parse_header(text)
    entries = core_epss.count_rows(text)
    if entries <= 0:
        raise HeisenbergError("epss-update", "EPSS feed parsed to zero rows (bad shape?)")
    meta = {
        "entries": entries,
        "model_version": header.get("model_version", ""),
        "score_date": header.get("score_date", ""),
        "source": source,
    }
    path = cache_root() / "epss.csv.gz"
    meta_path = cache_root() / "epss.meta.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw_bytes)
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    except OSError as exc:
        raise HeisenbergError("epss-write", f"could not persist the feed: {exc}") from exc
    return {**meta, "path": str(path)}


def epss_snapshot_info() -> dict | None:
    """Meta of the persisted EPSS feed (None when never imported)."""
    meta_path = cache_root() / "epss.meta.json"
    if not meta_path.exists():
        return None
    try:
        return json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def epss_feed_text() -> str | None:
    """Decompressed feed text (None when never imported)."""
    from heisenberg.core import epss as core_epss

    path = cache_root() / "epss.csv.gz"
    if not path.exists():
        return None
    try:
        return core_epss.decompress(path.read_bytes())
    except OSError:
        return None


def epss_match(cve: str) -> dict | None:
    """Quick CLI/MCP lookup of one CVE in the imported feed (with caveat)."""
    text = epss_feed_text()
    if text is None:
        raise UsageError("no EPSS feed: run `heisenberg epss update`")
    from heisenberg.core import epss as core_epss

    score = core_epss.lookup(cve, text)
    if score is None:
        return None
    return {
        "cve": score.cve,
        "epss": score.epss,
        "percentile": score.percentile,
        "note": core_epss.enrichment_note(score),
    }

def ioc_scan(path, ioc_list_text: str):
    """Operator-supplied IoC hash scan over an APK (see core/ioc.py).

    Whole-file hash match -> tier 4 (byte-identical to a known-bad
    sample); embedded member match -> tier 2; no match -> tier 1 with an
    explicit "this list only" caveat. No bundled hashes, ever.
    """
    from heisenberg.core import ioc as core_ioc

    target = _resolve_path(path)
    indicators = core_ioc.parse_ioc_list(ioc_list_text or "")
    if not indicators:
        raise UsageError(
            "IoC list parsed to zero indicators (expect md5/sha1/sha256 hex, one per line)"
        )
    return core_ioc.scan_apk(target, indicators)


def _apply_cve_enrichment(pipeline: _Pipeline) -> None:
    """Attach KEV/vulnrichment/EPSS context to CVE findings (in place, honest).

    Runs between the engine harvest and evidence verification so enriched
    fields ride along into every renderer. Laws honoured:
    KEV/vulnrichment/EPSS data is PRIORITISATION, never tier evidence - the
    tier contribution of an enriched CVE finding stays 1.
    """
    from heisenberg.core import epss as core_epss
    from heisenberg.core import kev as core_kev
    from heisenberg.models.options import Severity

    snapshot = kev_snapshot()
    records = vulnrichment_records()
    feed_text = epss_feed_text()
    if snapshot is None and records is None and feed_text is None:
        return

    # one streaming EPSS pass for every CVE the findings mention
    cves_in_titles = [
        (core_kev.cve_in(finding.title or ""), finding.title or "")
        for finding in pipeline.findings
    ]
    needed_cves = {
        cve for cve, title in cves_in_titles if cve and "CVE" in title
    }
    epss_scores = (
        core_epss.lookup_many(needed_cves, feed_text) if needed_cves and feed_text else {}
    )

    enriched: list[Finding] = []
    for finding in pipeline.findings:
        cve = core_kev.cve_in(finding.title or "")
        if cve is None or "CVE" not in (finding.title or ""):
            enriched.append(finding)
            continue
        severity = finding.severity
        title = finding.title
        limits = finding.limits
        remediation = finding.remediation
        masvs = finding.masvs
        m10 = finding.m1_m10

        if snapshot is not None:
            entry = snapshot.match(cve)
            if entry is not None:
                note = core_kev.enrichment_note(entry)
                title = f"{title} [CISA KEV]"
                severity = (
                    Severity.HIGH if severity.value in ("none", "low", "medium") else severity
                )
                limits = f"{limits or ''} | {note}".strip(" |")
                remediation = (
                    f"{remediation or ''} KEV: prioritise this upgrade - the CVE is "
                    "actively exploited in the wild."
                ).strip()
                masvs = tuple(masvs) + ("MASVS-CODE-3",)
                m10 = tuple(m10) + ("M2",)

        score = epss_scores.get(cve)
        if score is not None:
            limits = f"{limits or ''} | {core_epss.enrichment_note(score)}".strip(" |")
            remediation = (
                f"{remediation or ''} EPSS: rank remediation by the score - "
                "high scores first."
            ).strip()

        if records is not None:
            record = records.get(cve)
            if record is not None:
                summary = record.summary()
                limits = f"{limits or ''} | vulnrichment: {summary}".strip(" |")

        enriched.append(
            dataclasses.replace(
                finding,
                title=title,
                severity=severity,
                limits=limits or None,
                remediation=remediation or None,
                masvs=masvs,
                m1_m10=m10,
            )
        )
    pipeline.findings = enriched


__all__ = [
    "HeisenbergError",
    "UsageError",
    "baseline_accept",
    "baseline_list",
    "base_rate_report",
    "cache_root",
    "diff",
    "doctor",
    "evidence",
    "epss_match",
    "epss_snapshot_info",
    "epss_update",
    "inspect_package",
    "ioc_scan",
    "kev_match",
    "kev_snapshot",
    "kev_update",
    "masvs",
    "measure_corpus",
    "recent_runs",
    "rulegen",
    "scan",
    "vulnrichment_import",
    "vulnrichment_records",
]
