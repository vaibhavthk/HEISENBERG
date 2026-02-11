"""Engine output -> findings (core/engine_findings.py) - pure, redacted, honest.

Every engine adapter preserves its raw output under
``engines/<tool>/stdout.raw.txt`` in the scan workspace. This module turns
those raw texts into Findings whose evidence cites the FACADE-written
normalised dump ``engines/<tool>/findings.txt`` (one line per finding,
masked) so that ``core/evidence.verify()`` can re-read and re-hash exactly
the cited line.

Laws honoured here:

* REDACTION BY DESIGN - every dump line is masked through the core secret
  pattern table before it becomes evidence; plaintext never enters a
  result (tests/test_redaction.py enforces it end-to-end);
* HONEST TIERS - engine findings cap their tier contribution at 2: a
  behaviour rule or a capability match is *indication*, not a verified
  source->sink path; tier 3 stays reserved for demonstrated dataflow and
  tier 4 for signature matches;
* UNMEASURED RATES - engine findings carry ``base_rate=None`` ("never
  measured") instead of an invented number.

Input is TEXT (never paths): the facade reads the artifact; the core
stays free of filesystem writes.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from heisenberg.core.evidence import snippet_hash
from heisenberg.models.evidence import Evidence, EvidenceLocation
from heisenberg.models.finding import Confidence, Finding, Severity

# --------------------------------------------------------------------------
# the harvest container
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class EngineHarvest:
    """Normalised dump lines + the findings that cite them."""

    dump_lines: tuple[str, ...] = ()
    findings: tuple[Finding, ...] = ()


def parse(tool: str, raw: str) -> EngineHarvest:
    """Dispatch on the tool name; unknown tools yield an empty harvest."""
    if not raw.strip():
        return EngineHarvest()
    if tool == "apkid":
        return from_apkid(raw)
    if tool == "semgrep":
        return from_semgrep(raw)
    if tool == "trufflehog":
        return from_trufflehog(raw)
    if tool == "quark":
        return from_quark(raw)
    if tool == "grype":
        return from_grype(raw)
    if tool == "capa":
        return from_capa(raw)
    if tool == "floss":
        return from_floss(raw)
    if tool == "syft":
        return from_syft(raw)
    if tool == "sootup":
        return from_sootup(raw)
    return EngineHarvest()


def harvest_from_record(tool: str, artifact_text: str) -> EngineHarvest:
    """Alias used by the facade: parse the recorded artifact for a tool."""
    return parse(tool, artifact_text)


# --------------------------------------------------------------------------
# shared helpers
# --------------------------------------------------------------------------

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] | None = None


def _patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    """Lazy import of the core secret pattern table (redaction source)."""
    global _SECRET_PATTERNS
    if _SECRET_PATTERNS is None:
        from heisenberg.core import secrets as core_secrets

        _SECRET_PATTERNS = tuple(
            (secret_type, pattern) for secret_type, _t, _s, pattern in core_secrets._PATTERNS
        )
    return _SECRET_PATTERNS


def mask(line: str) -> str:
    """Mask secret-shaped content in a line about to become evidence."""
    masked = line
    for secret_type, pattern in _patterns():
        if pattern.search(masked):
            masked = pattern.sub(f"[REDACTED:{secret_type}]", masked)
    return masked


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _finding(
    tool: str,
    index: int,
    rule: str,
    title: str,
    severity: Severity,
    tier_contribution: int,
    confidence: Confidence,
    entity: str,
    line_no: int,
    snippet: str,
    masvs: tuple[str, ...] = (),
    m1_m10: tuple[str, ...] = (),
    remediation: str | None = None,
    limits: str | None = None,
) -> Finding:
    return Finding(
        id=f"HBS-ENG-{tool.upper()}-{index:03d}",
        rule=rule,
        title=title,
        severity=severity,
        tier_contribution=tier_contribution,
        confidence=confidence,
        base_rate=None,  # never measured: no invented numbers
        evidence=Evidence(
            artifact=f"engines/{tool}/findings.txt",
            entity=entity,
            location=EvidenceLocation(line=line_no),
            snippet_hash=snippet_hash(snippet),
        ),
        masvs=masvs,
        m1_m10=m1_m10,
        remediation=remediation,
        limits=limits,
    )


def _json_load(raw: str) -> object | None:
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None


# --------------------------------------------------------------------------
# apkid - packer / obfuscator / anti-analysis triage
# --------------------------------------------------------------------------

_APKID_CATEGORIES = {
    "packer": (
        Severity.HIGH, 2, Confidence.HIGH, "MASVS-RESILIENCE-1", "M10",
    ),
    "obfuscator": (Severity.LOW, 1, Confidence.LOW, "MASVS-RESILIENCE-1", "M10"),
    "anti_vm": (Severity.MEDIUM, 2, Confidence.MEDIUM, "MASVS-RESILIENCE-1", "M10"),
    "anti_debug": (Severity.MEDIUM, 2, Confidence.MEDIUM, "MASVS-RESILIENCE-1", "M10"),
    "anti_disassembly": (Severity.MEDIUM, 2, Confidence.MEDIUM, "MASVS-RESILIENCE-1", "M10"),
    "anti_strings": (Severity.MEDIUM, 2, Confidence.MEDIUM, "MASVS-RESILIENCE-1", "M10"),
    "abnormal": (Severity.MEDIUM, 2, Confidence.MEDIUM, "MASVS-RESILIENCE-1", "M10"),
    "compiler": (Severity.NONE, 1, Confidence.HIGH, "", ""),
    "virtual_memory": (Severity.NONE, 1, Confidence.HIGH, "", ""),
}
_APKID_TITLES = {
    "packer": "APK packed with a protection shell",
    "obfuscator": "Obfuscator identified in the APK",
    "anti_vm": "Anti-VM / anti-emulation checks present",
    "anti_debug": "Anti-debugging checks present",
    "anti_disassembly": "Anti-disassembly constructs present",
    "anti_strings": "String-table obfuscation present",
    "abnormal": "Abnormal APK structure",
    "compiler": "Compiler identified (informational)",
    "virtual_memory": "Virtual-memory constructs (informational)",
}


def from_apkid(raw: str) -> EngineHarvest:
    """Tolerant parse of the apkid JSON report.

    apkid's exact JSON shape drifted across versions (flat category dicts
    vs yara-rule/meta nesting), so we walk the whole tree and collect
    (category, value) pairs wherever a known category key appears.
    """
    data = _json_load(raw)
    if not isinstance(data, dict):
        return EngineHarvest()

    collected: dict[str, list[str]] = {}

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in _APKID_CATEGORIES:
                    for item in _flatten(value):
                        bucket = collected.setdefault(key, [])
                        if item not in bucket:
                            bucket.append(item)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)

    lines: list[str] = []
    findings: list[Finding] = []
    for category in sorted(collected):
        severity, tier, confidence, masvs, m10 = _APKID_CATEGORIES[category]
        for value in sorted(collected[category]):
            line = mask(f"apkid: {category} = {value}")
            lines.append(line)
            findings.append(
                _finding(
                    tool="apkid",
                    index=len(findings) + 1,
                    rule=f"HBS-ENG-APKID-{category.upper()}",
                    title=_APKID_TITLES.get(category, f"apkid: {category}"),
                    severity=severity,
                    tier_contribution=tier,
                    confidence=confidence,
                    entity=f"apkid.{category}",
                    line_no=len(lines),
                    snippet=line,
                    masvs=(masvs,) if masvs else (),
                    m1_m10=(m10,) if m10 else (),
                    remediation=(
                        "Unpack or analyse with a decompiler that understands the shell "
                        "(jadx per-DEX retry or dynamic unpacking) before trusting the surface."
                        if category == "packer"
                        else None
                    ),
                    limits="apkid is a fingerprint: a packer/anti-analysis name proves the construct exists, not malicious intent",
                )
            )
    return EngineHarvest(dump_lines=tuple(lines), findings=tuple(findings))


def _flatten(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            out.extend(_flatten(item))
        return out
    if isinstance(value, dict):
        out = []
        for item in value.values():
            out.extend(_flatten(item))
        return out
    if isinstance(value, (int, float, bool)):
        return [str(value)]
    return []


# --------------------------------------------------------------------------
# semgrep - taint rules over decompiled sources
# --------------------------------------------------------------------------

_SEMGREP_SEVERITY = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "info": Severity.LOW,
}


def from_semgrep(raw: str) -> EngineHarvest:
    """Parse semgrep's JSON report for our rule pack (data/semgrep/*.yaml)."""
    data = _json_load(raw)
    if not isinstance(data, dict):
        return EngineHarvest()
    results = data.get("results")
    if not isinstance(results, list):
        return EngineHarvest()

    lines: list[str] = []
    findings: list[Finding] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        check_id = str(result.get("check_id", "unknown"))
        path = str(result.get("path", ""))
        start = result.get("start") or {}
        line_no_src = start.get("line") if isinstance(start, dict) else None
        extra = result.get("extra") or {}
        message = str(extra.get("message", "")) if isinstance(extra, dict) else ""
        metadata = extra.get("metadata") if isinstance(extra, dict) else None
        meta = metadata if isinstance(metadata, dict) else {}

        severity = _SEMGREP_SEVERITY.get(
            str(extra.get("severity", "warning")).lower() if isinstance(extra, dict) else "",
            Severity.MEDIUM,
        )
        tier = min(int(meta.get("tier_contribution", 2) or 2), 2)
        masvs = tuple(str(v) for v in meta.get("masvs", ()) or ())
        m10 = tuple(str(v) for v in meta.get("m1_m10", ()) or ())
        title = str(meta.get("title") or message or check_id)

        line = mask(f"semgrep: {check_id} {path}:{line_no_src} {message}")
        lines.append(line)
        findings.append(
            _finding(
                tool="semgrep",
                index=len(findings) + 1,
                rule=f"HBS-ENG-SEMGREP-{check_id}",
                title=title[:160],
                severity=severity,
                tier_contribution=tier,
                confidence=Confidence.MEDIUM,
                entity=f"{path}:{line_no_src}",
                line_no=len(lines),
                snippet=line,
                masvs=masvs,
                m1_m10=m10,
                remediation=str(meta.get("remediation")) if meta.get("remediation") else None,
                limits="pattern match on decompiled sources: not a verified dataflow (taint tracing needs a CFG engine)",
            )
        )
    return EngineHarvest(dump_lines=tuple(lines), findings=tuple(findings))


# --------------------------------------------------------------------------
# trufflehog - secret candidates (redacted by design)
# --------------------------------------------------------------------------


def from_trufflehog(raw: str) -> EngineHarvest:
    """Parse the JSONL stream; plaintext is masked before ANY line is built."""
    lines: list[str] = []
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for raw_line in raw.splitlines():
        raw_line = raw_line.strip()
        if not raw_line.startswith("{"):
            continue
        entry = _json_load(raw_line)
        if not isinstance(entry, dict):
            continue
        detector = str(entry.get("detectorName") or entry.get("DetectorName") or "unknown")
        verified = bool(entry.get("verified", False))
        raw_secret = str(entry.get("raw", "") or "")
        fingerprint = _fingerprint(raw_secret) if raw_secret else "n/a"
        key = (detector, fingerprint)
        if key in seen:
            continue
        seen.add(key)

        content = mask(f"trufflehog: detector={detector} verified={verified} sha256:{fingerprint}")
        lines.append(content)
        findings.append(
            _finding(
                tool="trufflehog",
                index=len(findings) + 1,
                rule=f"HBS-ENG-TRUFFLEHOG-{detector.upper()}",
                title=f"Secret candidate detected by trufflehog: {detector}",
                severity=Severity.HIGH,
                tier_contribution=2,
                confidence=Confidence.HIGH if verified else Confidence.LOW,
                entity=f"secret:{detector}",
                line_no=len(lines),
                snippet=content,
                masvs=("MASVS-STORAGE-1",),
                m1_m10=("M1",),
                remediation="Rotate the exposed credential and move it to server-side or Keystore-backed storage.",
                limits=(
                    "candidate only: trufflehog ran with --no-verification (offline by default); "
                    "confirm the credential is live before rotating production secrets"
                ),
            )
        )
    return EngineHarvest(dump_lines=tuple(lines), findings=tuple(findings))


# --------------------------------------------------------------------------
# quark - behavioural rules
# --------------------------------------------------------------------------


def from_quark(raw: str) -> EngineHarvest:
    """Parse the quark JSON report; high-confidence behaviours cap at tier 2."""
    data = _json_load(raw)
    if not isinstance(data, dict):
        return EngineHarvest()

    behaviours: list[tuple[str, int]] = []

    def walk(node: object) -> None:
        if isinstance(node, dict):
            crime = node.get("crime")
            confidence = node.get("confidence")
            if isinstance(crime, str) and confidence is not None:
                try:
                    behaviours.append((crime, int(confidence)))
                except (TypeError, ValueError):
                    pass
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)

    lines: list[str] = []
    findings: list[Finding] = []
    seen: set[str] = set()
    for crime, confidence in sorted(behaviours):
        if crime in seen:
            continue
        seen.add(crime)
        line = mask(f"quark: confidence={confidence}% crime={crime}")
        lines.append(line)
        tier = 2 if confidence >= 80 else 1
        findings.append(
            _finding(
                tool="quark",
                index=len(findings) + 1,
                rule="HBS-ENG-QUARK-BEHAVIOUR",
                title=f"Behavioural rule matched at {confidence}% confidence: {crime}",
                severity=Severity.MEDIUM if confidence >= 80 else Severity.LOW,
                tier_contribution=tier,
                confidence=Confidence.MEDIUM if confidence >= 80 else Confidence.LOW,
                entity="quark.behaviour",
                line_no=len(lines),
                snippet=line,
                masvs=("MASVS-RESILIENCE-1",),
                m1_m10=("M10",),
                remediation=None,
                limits="quark confidence is API co-occurrence correlation, NOT a verified source->sink path (tier capped at 2)",
            )
        )
    return EngineHarvest(dump_lines=tuple(lines), findings=tuple(findings))


# --------------------------------------------------------------------------
# grype - CVE matches
# --------------------------------------------------------------------------


def from_grype(raw: str) -> EngineHarvest:
    """Parse the grype JSON report; CVEs are risk, never demonstrated harm."""
    data = _json_load(raw)
    if not isinstance(data, dict):
        return EngineHarvest()
    matches = data.get("matches")
    if not isinstance(matches, list):
        return EngineHarvest()

    severity_map = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "negligible": Severity.LOW,
        "unknown": Severity.LOW,
    }
    lines: list[str] = []
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for match in matches:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        if not isinstance(vuln, dict) or not isinstance(artifact, dict):
            continue
        cve = str(vuln.get("id") or "unknown")
        name = str(artifact.get("name") or "unknown")
        version = str(artifact.get("version") or "?")
        severity = severity_map.get(
            str(vuln.get("severity", "unknown")).lower(), Severity.LOW
        )
        key = (cve, name, version)
        if key in seen:
            continue
        seen.add(key)

        line = mask(f"grype: {cve} severity={vuln.get('severity', 'unknown')} in {name}@{version}")
        lines.append(line)
        findings.append(
            _finding(
                tool="grype",
                index=len(findings) + 1,
                rule="HBS-ENG-GRYPE-CVE",
                title=f"Known vulnerability {cve} in {name}@{version}",
                severity=severity,
                tier_contribution=1,  # CVEs are supply-chain risk, not demonstrated behaviour
                confidence=Confidence.MEDIUM,
                entity=f"{name}@{version}",
                line_no=len(lines),
                snippet=line,
                remediation="Upgrade the vulnerable component; check EPSS/KEV priority locally if available.",
                limits="version-based matching: the affected code path may never execute",
            )
        )
    return EngineHarvest(dump_lines=tuple(lines), findings=tuple(findings))


# --------------------------------------------------------------------------
# capa - native capabilities
# --------------------------------------------------------------------------


def from_capa(raw: str) -> EngineHarvest:
    """Parse concatenated capa JSON documents (### <lib> separators)."""
    lines: list[str] = []
    findings: list[Finding] = []

    for chunk in _split_documents(raw):
        marker = chunk[0]
        data = _json_load(chunk[1])
        if not isinstance(data, dict):
            continue
        rules = data.get("rules")
        if not isinstance(rules, dict):
            continue
        for name in sorted(rules):
            spec = rules[name] if isinstance(rules[name], dict) else {}
            if not _capa_matched(spec):
                continue
            meta = spec.get("meta") if isinstance(spec.get("meta"), dict) else {}
            namespace = str(meta.get("namespace", "")) if isinstance(meta, dict) else ""
            attack = meta.get("attack") if isinstance(meta, dict) else None
            attack_ids = ",".join(str(a) for a in attack) if isinstance(attack, list) else ""
            evasion = any(tag in namespace.lower() for tag in ("anti-analysis", "evasion", "anti-debug", "anti-vm"))
            line = mask(f"capa: {name} lib={marker} namespace={namespace} attack={attack_ids}")
            lines.append(line)
            findings.append(
                _finding(
                    tool="capa",
                    index=len(findings) + 1,
                    rule="HBS-ENG-CAPA-CAPABILITY",
                    title=f"Native capability in {marker}: {name}",
                    severity=Severity.MEDIUM if evasion else Severity.LOW,
                    tier_contribution=2 if evasion else 1,
                    confidence=Confidence.MEDIUM,
                    entity=f"native:{name}",
                    line_no=len(lines),
                    snippet=line,
                    masvs=("MASVS-RESILIENCE-1",) if evasion else (),
                    m1_m10=("M10",) if evasion else (),
                    remediation=None,
                    limits="capability rules identify code patterns, not executed behaviour (static, never run)",
                )
            )
    return EngineHarvest(dump_lines=tuple(lines), findings=tuple(findings))


def _capa_matched(spec: dict) -> bool:
    matches = spec.get("matches")
    if matches is None:
        return True  # pre-v7 formats list only matched rules
    return bool(matches)


# --------------------------------------------------------------------------
# floss - recovered native strings (secret indicator pass)
# --------------------------------------------------------------------------


def from_floss(raw: str) -> EngineHarvest:
    """Parse concatenated FLOSS JSON documents; scan recovered strings for secrets.

    Recovered plaintext is masked into the dump; only secret-shaped hits
    become findings - the plain string dump itself stays as evidence context.
    """
    lines: list[str] = []
    findings: list[Finding] = []
    seen: set[str] = set()

    for chunk in _split_documents(raw):
        marker = chunk[0]
        data = _json_load(chunk[1])
        if not isinstance(data, dict):
            continue
        strings = data.get("strings")
        if not isinstance(strings, dict):
            continue
        for kind in sorted(strings):
            entries = strings[kind]
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if isinstance(entry, dict):
                    text = str(entry.get("string", "") or "")
                else:
                    text = str(entry)
                if not text or len(text) < 8:
                    continue
                for secret_type, pattern in _patterns():
                    if not pattern.search(text):
                        continue
                    fingerprint = _fingerprint(text)
                    key = f"{secret_type}:{fingerprint}"
                    if key in seen:
                        continue
                    seen.add(key)
                    preview = _redact_preview(text)
                    line = mask(f"floss: {secret_type} sha256:{fingerprint} len={len(text)} {preview} in {marker}")
                    lines.append(line)
                    findings.append(
                        _finding(
                            tool="floss",
                            index=len(findings) + 1,
                            rule=f"HBS-ENG-FLOSS-{secret_type.upper()}",
                            title=f"Secret-shaped string recovered from native library ({secret_type})",
                            severity=Severity.HIGH,
                            tier_contribution=2,
                            confidence=Confidence.LOW,
                            entity=f"native_string:{secret_type}",
                            line_no=len(lines),
                            snippet=line,
                            masvs=("MASVS-STORAGE-1",),
                            m1_m10=("M1",),
                            remediation="Rotate the embedded credential; native libraries are trivially recoverable.",
                            limits="offline candidate recovered from a .so: confirm live validity before rotation",
                        )
                    )
    return EngineHarvest(dump_lines=tuple(lines), findings=tuple(findings))


def _redact_preview(value: str) -> str:
    """Same preview form the in-process secret scan uses (core/secrets)."""
    if len(value) <= 8:
        return value[:2] + "***"
    return f"{value[:4]}...{value[-2:]} ({len(value)} chars)"


def _split_documents(raw: str) -> list[tuple[str, str]]:
    """Split the concatenated per-lib JSON documents on ### markers."""
    chunks: list[tuple[str, str]] = []
    current_label = ""
    buffer: list[str] = []
    for raw_line in raw.splitlines():
        if raw_line.startswith("### "):
            if buffer:
                chunks.append((current_label, "\n".join(buffer)))
                buffer = []
            current_label = raw_line[4:].strip()
            continue
        if raw_line.lstrip().startswith("{") or buffer:
            buffer.append(raw_line)
    if buffer:
        chunks.append((current_label, "\n".join(buffer)))
    # A stray single document without markers still parses.
    if not chunks and raw.lstrip().startswith("{"):
        chunks.append(("", raw))
    return chunks


# --------------------------------------------------------------------------
# syft - SBOM components (inventory dump; findings come from grype)
# --------------------------------------------------------------------------


def from_syft(raw: str) -> EngineHarvest:
    """Dump the syft CycloneDX component list; no findings of its own.

    The SBOM is inventory: vulnerabilities are grype's job, and inventory
    is not a security finding. The dump is the artifact the SBOM ledger
    row can point at.
    """
    data = _json_load(raw)
    if not isinstance(data, dict):
        return EngineHarvest()
    components = data.get("components")
    if not isinstance(components, list):
        return EngineHarvest()
    lines: list[str] = []
    seen: set[str] = set()
    for component in components:
        if not isinstance(component, dict):
            continue
        name = str(component.get("name") or "unknown")
        version = str(component.get("version") or "?")
        purl = str(component.get("purl") or "-")
        kind = str(component.get("type") or "library")
        key = f"{name}@{version}"
        if key in seen:
            continue
        seen.add(key)
        lines.append(mask(f"syft: {kind} {name}@{version} purl={purl}"))
    return EngineHarvest(dump_lines=tuple(lines), findings=())


# --------------------------------------------------------------------------
# sootup - solver-verified source->sink taint paths (THE tier-3 engine)
# --------------------------------------------------------------------------

# sink label -> (severity, masvs, m1_m10) mirroring the project's rule families
_SOOTUP_SINK_MAP: dict[str, tuple[Severity, str, str]] = {
    "network": (Severity.HIGH, "MASVS-PRIVACY-1", "M5"),
    "local storage": (Severity.MEDIUM, "MASVS-STORAGE-2", "M9"),
    "file write": (Severity.MEDIUM, "MASVS-STORAGE-2", "M9"),
    "database write": (Severity.MEDIUM, "MASVS-STORAGE-2", "M9"),
    "log output": (Severity.MEDIUM, "MASVS-STORAGE-2", "M9"),
    "inter-process transport": (Severity.MEDIUM, "MASVS-PLATFORM-1", "M8"),
    "web transport": (Severity.HIGH, "MASVS-PLATFORM-2", "M8"),
    "JS bridge": (Severity.HIGH, "MASVS-PLATFORM-2", "M8"),
}

_SOOTUP_TITLES: dict[str, str] = {
    "network": "Sensitive data flows from a privacy source to a network sink",
    "local storage": "Sensitive data flows into local storage",
    "file write": "Sensitive data flows into a written file",
    "database write": "Sensitive data flows into a database write",
    "log output": "Sensitive data flows into the system log",
    "inter-process transport": "Sensitive data flows across processes (IPC)",
    "web transport": "Sensitive data flows into a WebView URL",
    "JS bridge": "Sensitive data flows into a JavaScript bridge call",
}


def from_sootup(raw: str) -> EngineHarvest:
    """Parse the SootUp runner JSON contract into tier-3 taint findings.

    THE exception in the engine tier law: every other engine finding caps its
    tier contribution at 2 (indication, not demonstration). A SootUp finding
    is a solver-verified interprocedural source->sink path - demonstrated
    dataflow - so it may carry ``tier_contribution=3``. The Evidence Tier
    laws still bind it completely:

    * LAW 2: an UNVERIFIED path caps at 2 (the facade re-verified the dump
      line like any other finding; failure downgrades it honestly);
    * LAW 1: a MEASURED liar never raises the tier - the facade attaches the
      measured rate when the rule was on a measured corpus, so a path that
      fires on legitimate apps cannot manufacture severity.

    The dump line cites the whole path (source site, sink site, methods) so
    re-verification re-reads exactly the claim the finding makes.
    """
    data = _json_load(raw)
    if not isinstance(data, dict):
        return EngineHarvest()
    findings_json = data.get("findings")
    if not isinstance(findings_json, list):
        return EngineHarvest()

    lines: list[str] = []
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for entry in findings_json:
        if not isinstance(entry, dict):
            continue
        source_label = str(entry.get("source_label") or "sensitive source")
        sink_label = str(entry.get("sink_label") or "sink")
        sink_api = str(entry.get("sink") or "?")
        sink_method = str(entry.get("sink_method") or "?")
        source_method = str(entry.get("source_method") or "?")
        origin = str(entry.get("source") or "?")
        sink_stmt = entry.get("sink_stmt")
        source_stmt = entry.get("source_stmt")
        path = entry.get("path") if isinstance(entry.get("path"), list) else []
        key = (origin, sink_api, sink_method)
        if key in seen:
            continue
        seen.add(key)

        severity, masvs, m10 = _SOOTUP_SINK_MAP.get(sink_label, (Severity.HIGH, "MASVS-PRIVACY-1", "M5"))
        path_text = " -> ".join(str(sig) for sig in path[:6]) if path else f"{source_method} -> {sink_method}"
        line = mask(
            f"sootup: {source_label} -> {sink_label} | source {origin} @ {source_stmt}"
            f" | sink {sink_api} in {sink_method} @ {sink_stmt} | path {path_text}"
        )
        lines.append(line)
        findings.append(
            _finding(
                tool="sootup",
                index=len(findings) + 1,
                rule=f"HBS-ENG-SOOTUP-TAINT-{sink_label.upper().replace(' ', '-')}",
                title=_SOOTUP_TITLES.get(sink_label, f"Sensitive data reaches {sink_label}"),
                severity=severity,
                tier_contribution=3,  # solver-verified dataflow: the ONLY engine allowed 3
                confidence=Confidence.HIGH,
                entity=f"taint:{sink_label}:{source_label}",
                line_no=len(lines),
                snippet=line,
                masvs=(masvs,),
                m1_m10=(m10,),
                remediation=(
                    "Trace the cited path in the sources: confirm the data is actually sensitive "
                    "in context, then cut the flow (or sanitise at the source, e.g. hash/truncate)."
                ),
                limits=(
                    "IFDS over locals with a CHA call graph: no heap/field/alias tracking; "
                    "sanitiser boundaries honoured; the method path explains HOW taint could travel"
                ),
            )
        )
    return EngineHarvest(dump_lines=tuple(lines), findings=tuple(findings))


__all__ = [
    "EngineHarvest",
    "harvest_from_record",
    "mask",
    "parse",
]
