"""The full in-process pipeline under test (tests/test_pipeline.py).

End-to-end facade runs on the synthetic fixtures: every capability family
asserted against KNOWN fixture facts (the fixture builder's specs are the
ground truth), with the coverage ledger and evidence verification checked.
"""

from __future__ import annotations

from heisenberg import api
from heisenberg.models.options import ScanOptions


def _scan(path) -> object:
    return api.scan(path, options=ScanOptions())


# ---------------------------------------------------------------- manifest


def test_manifest_analysis_good(demo_good_apk) -> None:
    r = _scan(demo_good_apk)
    assert r.manifest is not None and r.manifest.parse_status == "parsed"
    assert r.manifest.package == "com.heisenberg.demo"
    assert r.manifest.version_name == "1.0"
    assert r.manifest.version_code == 1
    assert r.manifest.min_sdk == 24 and r.manifest.target_sdk == 34
    assert r.manifest.debuggable is False
    assert r.manifest.allow_backup is False
    assert r.manifest.uses_cleartext_traffic is False
    assert r.package_name == "com.heisenberg.demo"


def test_components_and_export_reasons(demo_good_apk) -> None:
    r = _scan(demo_good_apk)
    kinds = {c.name: (c.kind, c.exported, c.export_reason) for c in r.components}
    assert kinds["com.heisenberg.demo.MainActivity"][0] == "activity"
    # exported by intent-filter (implicit capability), not declared
    assert kinds["com.heisenberg.demo.MainActivity"][1] is True
    assert kinds["com.heisenberg.demo.MainActivity"][2] == "intent-filter"
    assert kinds["com.heisenberg.demo.SyncService"][1] is False  # explicit false


def test_permissions_declared(demo_good_apk) -> None:
    r = _scan(demo_good_apk)
    names = {p.name for p in r.permissions}
    assert "android.permission.INTERNET" in names
    assert "android.permission.ACCESS_FINE_LOCATION" in names


# ------------------------------------------------------------------ signer


def test_signer_identity_good(demo_good_apk) -> None:
    r = _scan(demo_good_apk)
    assert r.signer is not None
    assert r.signer.scheme == "v2+v1"
    assert r.signer.cert_subject == "CN=Heisenberg Fixture,O=HEISENBERG,C=IN"
    assert r.signer.reference_key and r.signer.reference_key.startswith("refkey:")


def test_unsigned_package_flagged(unsigned_apk) -> None:
    r = _scan(unsigned_apk)
    assert r.signer is not None and r.signer.scheme == "unsigned"
    rules = {f.rule for f in r.findings}
    assert "HBS-IDENTITY-UNSIGNED" in rules


def test_reference_key_stable_across_scans(demo_good_apk, demo_bad_apk) -> None:
    r1 = _scan(demo_good_apk)
    r2 = _scan(demo_bad_apk)  # same pinned signer cert
    assert r1.signer.reference_key == r2.signer.reference_key


# ------------------------------------------------------------- dex surface


def test_dex_surface_exposed(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    assert r.dex is not None and r.dex.parse_status == "parsed"
    assert r.dex.dex_count == 1
    assert r.dex.class_defs >= 8


def test_endpoints_extracted(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    raws = {e.raw for e in r.endpoints}
    assert "http://evil.example:8080/stage2.bin" in raws
    assert "http://track.evil.example/pixel.gif" in raws
    assert "wss://evil.example/exfil" in raws
    http = [e for e in r.endpoints if e.scheme == "http"]
    assert all(e.port in (80, 8080) for e in http)


def test_endpoints_good_app_all_https(demo_good_apk) -> None:
    r = _scan(demo_good_apk)
    assert {e.scheme for e in r.endpoints} == {"https"}


# ------------------------------------------------------------- permissions


def test_used_not_declared_flags(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    rules = {f.rule: f for f in r.findings}
    assert "HBS-PERM-USED-NOT-DECLARED" in rules
    titles = " ".join(f.title for f in r.findings if f.rule == "HBS-PERM-USED-NOT-DECLARED")
    for perm in ("READ_SMS", "READ_PHONE_STATE", "SEND_SMS"):
        assert perm in titles


# ---------------------------------------------------------------- secrets


def test_secrets_detected_redacted(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    types = {s.type for s in r.secrets}
    assert {"private-key", "aws-access-key", "github-token", "stripe-key"} <= types
    for secret in r.secrets:
        assert secret.fingerprint and len(secret.fingerprint) == 12
        assert secret.verified_live is None  # never guessed offline
        assert "..." in secret.preview or secret.preview.endswith("***")


# ----------------------------------------------------------------- triage


def test_packer_detected(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    rules = {f.rule: f for f in r.findings}
    assert "HBS-TRI-PACKER" in rules
    assert "360 Jiagu" in rules["HBS-TRI-PACKER"].title


def test_obfuscation_heavy(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    rules = {f.rule for f in r.findings}
    assert "HBS-TRI-OBFUSCATION" in rules  # fixture has a/b/a1 style names


# ----------------------------------------------------------------- threat


def test_threat_findings_and_entry_graph(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    rules = {f.rule for f in r.findings}
    assert "HBS-THREAT-EXPORTED-PROVIDER" in rules
    assert "HBS-THREAT-DEBUGGABLE" in rules
    assert "HBS-THREAT-HIGH-VALUE-RECEIVER" in rules
    graph = r.entry_graph
    assert graph is not None and len(graph.nodes) == 3  # manifest + receiver + provider
    assert any(edge.label == "exported" for edge in graph.edges)
    provider = next(n for n in graph.nodes if n.kind == "provider")
    assert provider.risk == "unguarded provider"


# ------------------------------------------------------------------ rules


def test_yaml_rules_fired(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    rules = {f.rule for f in r.findings}
    assert "MASVS-CRYPTO-1/weak-cipher-des" in rules
    assert "MASVS-NETWORK-2/trust-all-hostnames" in rules
    assert "MASVS-PLATFORM-2/js-bridge" in rules
    assert "MASVS-NETWORK-1/cleartext-url" in rules
    assert "HBS-IND/DYNAMIC-LOAD" in rules


# ------------------------------------------------------------------ masvs


def test_masvs_audit_shape(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    assert r.masvs is not None
    assert len(r.masvs.controls) == 24
    failed = [c.control_id for c in r.masvs.controls if c.status == "fail"]
    assert "MASVS-CRYPTO-1" in failed
    assert "MASVS-NETWORK-1" in failed


def test_masvs_pass_from_positive_evidence(demo_good_apk) -> None:
    r = _scan(demo_good_apk)
    assert r.masvs is not None
    passed = {c.control_id for c in r.masvs.controls if c.status == "pass"}
    # positive evidence: usesCleartextTraffic=false + no cleartext endpoints
    assert "MASVS-NETWORK-1" in passed
    note = next(c.note for c in r.masvs.controls if c.control_id == "MASVS-NETWORK-1")
    assert "usesCleartextTraffic=false" in note
    # a finding tagging a control FAILS it, even with a positive manifest flag
    failed = {c.control_id for c in r.masvs.controls if c.status == "fail"}
    assert "MASVS-STORAGE-2" in failed  # external-storage rule fired


def test_masvs_never_silent_pass_without_evidence(unsigned_apk) -> None:
    r = _scan(unsigned_apk)
    assert r.manifest is not None and r.manifest.parse_status == "parsed"
    for control in r.masvs.controls:
        if control.status == "pass":
            assert control.note  # a pass must always name its evidence


# ------------------------------------------------------------------- tier


def test_tier_two_for_evasion(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    assert r.tier.value == 2  # packer/unsigned-ish evasion evidence, verified
    assert "verified" in r.tier_reason


def test_tier_capped_in_process(demo_good_apk) -> None:
    # in-process findings max out at tier 2: tier 3 needs engine-verified taint
    r = _scan(demo_good_apk)
    assert r.tier.value <= 2


# --------------------------------------------------------------- evidence


def test_every_finding_verified_or_reason(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    assert r.findings
    for f in r.findings:
        assert f.verified is True, f"{f.id} must verify against the workspace dump"
        assert f.evidence is not None and f.evidence.artifact
        assert f.evidence.snippet_hash and f.evidence.snippet_hash.startswith("sha256:")
        assert f.evidence.location is not None and f.evidence.location.line


def test_deterministic_finding_ids(demo_bad_apk) -> None:
    r1 = _scan(demo_bad_apk)
    ids1 = [f.id for f in r1.findings]
    import os
    import tempfile

    os.environ["HEISENBERG_CACHE"] = tempfile.mkdtemp(prefix="heisenberg-det-")
    r2 = _scan(demo_bad_apk)
    assert [f.id for f in r2.findings] == ids1  # content-hash ids: stable


def test_ledger_honesty(demo_bad_apk) -> None:
    r = _scan(demo_bad_apk)
    covered = {e.capability for e in r.ledger.entries if e.status == "covered"}
    for cap in (
        "container.parse", "integrity.checks", "identity.signer", "manifest.components",
        "permissions.declared_vs_used", "endpoints.extract", "components.exported",
        "sdk.inventory", "masvs.audit", "evidence.verify", "triage.packers",
    ):
        assert cap in covered, f"{cap} must be covered in-process"
    gaps = {e.capability for e in r.ledger.entries if e.status == "not_checked"}
    assert "decompile.java" in gaps  # honest: engine rows stay unchecked


def test_inspect_pass_lighter(demo_bad_apk) -> None:
    r = api.inspect_package(demo_bad_apk, options=ScanOptions())
    assert r.container is not None and r.container.kind == "apk"
    assert r.sha256 and len(r.sha256) == 64
    assert r.findings == ()  # structural pass: no deep findings


def test_diff_reports_permission_and_component_changes(demo_good_apk, demo_bad_apk, unsigned_apk) -> None:
    d = api.diff(demo_good_apk, demo_bad_apk, options=ScanOptions())
    sections = {e.section for e in d.entries}
    assert "manifest" in sections  # package name changed
    assert "permissions" in sections
    assert "components" in sections

    # signed -> unsigned: the signer identity change is a first-class diff row
    d2 = api.diff(demo_good_apk, unsigned_apk, options=ScanOptions())
    signer_rows = [e for e in d2.entries if e.section == "signer"]
    assert any(e.key == "scheme" for e in signer_rows)
