"""The MCP server (mcp/server.py) - FastMCP + 14 thin tools.

Structure: the raw tool implementations below are PLAIN functions (no
fastmcp import needed to import this module - the Deletion Law test blocks
fastmcp and still imports this module successfully). ``build_server()``
lazily imports FastMCP and registers the very same functions as tools.

The tools contain NO analysis and NO business logic: each one calls an
api.* function, serialises through report/jsonr.py (the same canonical
path the CLI uses - the Equivalence Law) and pages via mcp/paging.py.
"""

from __future__ import annotations

from pathlib import Path

from heisenberg import api
from heisenberg.mcp import paging
from heisenberg.models.options import ScanOptions
from heisenberg.report import jsonr

# --------------------------------------------------------------------------
# raw implementations (importable without fastmcp)
# --------------------------------------------------------------------------


def inspect_apk(path: str) -> dict:
    """Inspect an APK-family package: container, digest, tier, engines used,
    ledger summary and (in later phases) package/signer/SDK inventory.

    Returns the full ScanResult document; summary-first truncation applies
    only beyond 32 KiB, with a cursor for get_evidence."""
    result = api.scan(Path(path), options=ScanOptions())
    payload = jsonr.to_dict(result)
    capped, truncated, cursor = paging.cap_payload(payload)
    if truncated:
        capped["truncated"] = True
        capped["cursor"] = cursor
    return capped


def list_components(path: str, kind: str | None = None, exported_only: bool = False) -> dict:
    """Manifest components (activities/services/receivers/providers) with
    export reasons and deep links. Filter by kind and exported_only."""
    result = api.scan(Path(path), options=ScanOptions())
    doc = jsonr.to_dict(result)
    components = doc.get("components", [])
    if kind:
        components = [c for c in components if c.get("kind") == kind]
    if exported_only:
        components = [c for c in components if c.get("exported")]
    return _wrap(doc, components=components)


def find_secrets(path: str, min_severity: str | None = None) -> dict:
    """Secret candidates - REDACTED: type, fingerprint and preview only,
    never the full value. Optionally filter by minimum severity."""
    result = api.scan(Path(path), options=ScanOptions())
    doc = jsonr.to_dict(result)
    secrets = doc.get("secrets", [])
    if min_severity:
        wanted = ("none", "low", "medium", "high", "critical")
        if min_severity in wanted:
            floor = wanted.index(min_severity)
            secrets = [
                s for s in secrets
                if s.get("severity") in wanted and wanted.index(s.get("severity")) >= floor
            ]
    return _wrap(doc, secrets=secrets)


def find_endpoints(path: str) -> dict:
    """Extracted URLs / hosts / IPs / WebSocket / Firebase / S3 endpoints,
    grouped and with the entity that referenced them."""
    result = api.scan(Path(path), options=ScanOptions())
    doc = jsonr.to_dict(result)
    return _wrap(doc, endpoints=doc.get("endpoints", []))


def check_crypto(path: str) -> dict:
    """Algorithms, modes, key sources and weak-crypto findings with paths."""
    result = api.scan(Path(path), options=ScanOptions())
    doc = jsonr.to_dict(result)
    crypto_findings = [f for f in doc.get("findings", []) if "CRYPTO" in " ".join(f.get("masvs", []))]
    return _wrap(doc, crypto=crypto_findings)


def check_network(path: str) -> dict:
    """Network security config, cleartext, pinning, trust-all, hostname
    verifier findings."""
    result = api.scan(Path(path), options=ScanOptions())
    doc = jsonr.to_dict(result)
    network_findings = [f for f in doc.get("findings", []) if "NETWORK" in " ".join(f.get("masvs", []))]
    return _wrap(doc, network=network_findings)


def taint_trace(path: str, source: str | None = None, sink: str | None = None) -> dict:
    """Source -> sink taint paths with CFG edges and sanitisers on path.
    A finding only reaches tier 3 on a full path without a sanitiser."""
    result = api.scan(Path(path), options=ScanOptions())
    doc = jsonr.to_dict(result)
    taint_findings = [
        f for f in doc.get("findings", []) if f.get("taint_path")
    ]
    return _wrap(
        doc,
        taint={
            "source_filter": source,
            "sink_filter": sink,
            "paths": taint_findings,
            "catalogue_note": "source/sink catalogues live in core/taint/sources.py",
        },
    )


def analyze_function(path: str, fqcn: str, method: str | None = None) -> dict:
    """Decompiled body + callers + callees + rule matches for one function."""
    result = api.scan(Path(path), options=ScanOptions())
    doc = jsonr.to_dict(result)
    decompile_cap = next(
        (e for e in doc["ledger"]["entries"] if e["capability"] == "decompile.java"),
        None,
    )
    return _wrap(
        doc,
        function={
            "fqcn": fqcn,
            "method": method,
            "decompiled_body": None,
            "note": (
                "decompile capability unavailable: "
                + (decompile_cap["reason"] if decompile_cap else "not attempted")
            ),
        },
    )


def check_sdk(path: str) -> dict:
    """SDK inventory + trackers + CVE/EPSS/KEV context for libraries."""
    result = api.scan(Path(path), options=ScanOptions())
    doc = jsonr.to_dict(result)
    return _wrap(doc, sdks=doc.get("sdks", []))


def check_native(path: str) -> dict:
    """Native .so analysis: ABI, ELF hardening, capa capabilities, FLOSS
    strings, JNI entry points."""
    result = api.scan(Path(path), options=ScanOptions())
    doc = jsonr.to_dict(result)
    native_findings = [f for f in doc.get("findings", []) if "native" in f.get("rule", "").lower()]
    return _wrap(doc, native=native_findings)


def masvs_score(path: str, group: str | None = None) -> dict:
    """MASVS 24-control audit: PASS/FAIL/INCONCLUSIVE per control with the
    evidence id for every non-inconclusive verdict."""
    report = api.masvs(Path(path), group=group, options=ScanOptions())
    return jsonr.to_dict(report)


def get_evidence(evidence_id: str, parent_id: str | None = None, root: str | None = None) -> dict:
    """Paged evidence detail. Summary-first responses carry a cursor that
    points here; ``parent_id`` pages through the chain (REA pattern)."""
    payload = api.evidence(
        evidence_id,
        root=Path(root) if root else api.cache_root(),
        parent_id=parent_id,
    )
    return jsonr.to_dict(payload)


def ioc_scan(path: str, hashes: list[str]) -> dict:
    """Match an APK (whole file + every container member) against an
    operator-supplied IoC hash list (md5/sha1/sha256, one per line -
    `label=` prefixes allowed).

    Whole-file hit -> tier 4 (byte-identical to a known-bad sample);
    embedded member hit -> tier 2; no hit -> tier 1 with the honest
    "this list only" caveat. NO hashes are bundled: intelligence is the
    operator's, matching is Heisenberg's."""
    report = api.ioc_scan(Path(path), "\n".join(hashes or []))
    return jsonr.to_dict(report)


def kev_match(cve: str) -> dict:
    """Look a CVE up in the imported CISA KEV snapshot (offline; import via
    `heisenberg kev update`). Answer carries the honest caveat: a KEV
    listing marks exploitation in the wild somewhere - never proof about
    a specific app."""
    try:
        entry = api.kev_match(cve)
    except api.UsageError as exc:
        return {"cve": cve, "kev": None, "note": exc.message}
    if entry is None:
        return {"cve": cve, "kev": False, "note": "not in the imported KEV snapshot"}
    return {**entry, "kev": True}


def epss_match(cve: str) -> dict:
    """Look a CVE up in the imported FIRST EPSS feed (offline; import via
    `heisenberg epss update`). The answer carries the honest caveat: EPSS
    estimates exploitation probability in the wild - never proof about a
    specific app."""
    try:
        score = api.epss_match(cve)
    except api.UsageError as exc:
        return {"cve": cve, "epss": None, "note": exc.message}
    if score is None:
        return {"cve": cve, "epss": None, "note": "not in the imported EPSS feed"}
    return {**score, "note": "EPSS is prioritisation, not proof this app is affected"}


def _wrap(doc: dict, **section) -> dict:
    """Envelope every section tool with the honesty fields."""
    env = paging.envelope(doc, section)
    capped, truncated, cursor = paging.cap_payload(env)
    if truncated:
        capped["truncated"] = True
        capped["cursor"] = cursor
    return capped


# Raw tool registry: name -> callable. ``heisenberg mcp --list-tools`` and
# tests import these WITHOUT fastmcp being installed.
TOOLS: dict[str, callable] = {
    "inspect_apk": inspect_apk,
    "list_components": list_components,
    "find_secrets": find_secrets,
    "find_endpoints": find_endpoints,
    "check_crypto": check_crypto,
    "check_network": check_network,
    "taint_trace": taint_trace,
    "analyze_function": analyze_function,
    "check_sdk": check_sdk,
    "check_native": check_native,
    "masvs_score": masvs_score,
    "get_evidence": get_evidence,
    "ioc_scan": ioc_scan,
    "kev_match": kev_match,
    "epss_match": epss_match,
}

TOOL_NAMES: tuple[str, ...] = tuple(TOOLS.keys())


def build_server():
    """Build the FastMCP instance. fastmcp is imported HERE (lazy) so this
    module - and the whole package - imports without the [mcp] extra."""
    from fastmcp import FastMCP

    from heisenberg import __version__

    mcp = FastMCP(
        name="heisenberg",
        version=__version__,
        instructions=(
            "Heisenberg: deterministic offline APK static analysis. "
            "Every response carries tier, verified, limits and ledger_gaps. "
            "Cite evidence ids for claims; call get_evidence for detail. "
            "Never claim a MASVS pass without evidence; repeat limits when "
            "asked about vulnerability."
        ),
    )
    for tool_fn in TOOLS.values():
        mcp.tool(tool_fn)
    return mcp


__all__ = ["TOOLS", "TOOL_NAMES", "build_server"]
