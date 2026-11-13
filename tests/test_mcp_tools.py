"""MCP tool surface (tests/test_mcp_tools.py).

The 12 tools against the real pipeline: redaction through tools, evidence
paging with parent ids, honesty fields on every envelope.
"""

from __future__ import annotations

from heisenberg.mcp import server as mcp_server


def test_find_secrets_redacted(demo_bad_apk) -> None:
    payload = mcp_server.TOOLS["find_secrets"](path=str(demo_bad_apk), min_severity="high")
    data = payload["data"]
    secrets = data["secrets"]
    assert secrets
    blob = repr(payload)
    assert "AKIAIOSFODNN7EXAMPLE" not in blob
    assert "sk_live_" + "abcdefabcdefabcdefabcdef" not in blob
    for secret in secrets:
        assert secret["fingerprint"] and secret["verified_live"] is None
    assert payload["tier"] is not None and payload["ledger_gaps"]


def test_list_components_filters(demo_bad_apk) -> None:
    payload = mcp_server.TOOLS["list_components"](path=str(demo_bad_apk), kind="receiver", exported_only=True)
    comps = payload["data"]["components"]
    assert len(comps) == 1
    assert comps[0]["name"] == "com.heisenberg.evil.SmsWatcher"
    assert comps[0]["exported"] is True


def test_masvs_tool_reports_fails(demo_bad_apk) -> None:
    payload = mcp_server.TOOLS["masvs_score"](path=str(demo_bad_apk))
    controls = payload["controls"]
    assert len(controls) == 24
    failed = {c["control_id"] for c in controls if c["status"] == "fail"}
    assert {"MASVS-CRYPTO-1", "MASVS-NETWORK-1"} <= failed


def test_check_sdk_lists_trackers(demo_bad_apk) -> None:
    payload = mcp_server.TOOLS["check_sdk"](path=str(demo_bad_apk))
    sdks = payload["data"]["sdks"]
    names = {s["name"] for s in sdks}
    assert "AppsFlyer" in names  # the fixture embeds a tracker SDK


def test_find_endpoints_lists_cleartext(demo_bad_apk) -> None:
    payload = mcp_server.TOOLS["find_endpoints"](path=str(demo_bad_apk))
    raws = {e["raw"] for e in payload["data"]["endpoints"]}
    assert "http://evil.example:8080/stage2.bin" in raws


def test_get_evidence_with_parent_id(demo_bad_apk) -> None:
    payload = mcp_server.TOOLS["inspect_apk"](path=str(demo_bad_apk))
    first = payload["findings"][0]
    evidence_id = f"ev-{first['id'].lower()}"
    got = mcp_server.TOOLS["get_evidence"](evidence_id=evidence_id, parent_id=None)
    assert got["found"] is True
    assert got["evidence"]["verified"] is True
    # parent mismatch is refused honestly
    wrong = mcp_server.TOOLS["get_evidence"](evidence_id=evidence_id, parent_id="ev-does-not-match")
    assert wrong["found"] is False


def test_taint_tool_honest_empty(demo_bad_apk) -> None:
    payload = mcp_server.TOOLS["taint_trace"](path=str(demo_bad_apk))
    assert payload["data"]["taint"]["paths"] == []
    note = payload["data"]["taint"]["catalogue_note"]
    assert "core/taint/sources.py" in note


def test_analyze_function_reports_capability_gap(demo_bad_apk) -> None:
    payload = mcp_server.TOOLS["analyze_function"](path=str(demo_bad_apk), fqcn="Lcom/heisenberg/evil/SmsWatcher;")
    fn = payload["data"]["function"]
    assert fn["decompiled_body"] is None
    assert "unavailable" in fn["note"]
