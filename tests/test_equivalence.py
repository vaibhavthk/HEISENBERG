"""The Equivalence Law (tests/test_equivalence.py).

Run scan() directly, then run it through the MCP tool function with
identical options; assert the serialised ScanResult JSON is byte-identical.
One facade, one serialiser, one result - CLI and MCP can never disagree.
"""

from __future__ import annotations

import json

from heisenberg import api
from heisenberg.mcp import server as mcp_server
from heisenberg.models.options import ScanOptions
from heisenberg.report import jsonr

EXPECTED_TOOLS = {
    "inspect_apk",
    "list_components",
    "find_secrets",
    "find_endpoints",
    "check_crypto",
    "check_network",
    "taint_trace",
    "analyze_function",
    "check_sdk",
    "check_native",
    "masvs_score",
    "get_evidence",
    "ioc_scan",
    "kev_match",
    "epss_match",
}


def test_cli_vs_mcp_byte_identical(fixture_apk) -> None:
    direct = api.scan(fixture_apk, options=ScanOptions())
    cli_json = jsonr.render(direct)

    tool = mcp_server.TOOLS["inspect_apk"]
    payload = tool(path=str(fixture_apk))
    mcp_json = json.dumps(payload, indent=2, ensure_ascii=False)

    assert cli_json == mcp_json, "CLI and MCP must produce byte-identical ScanResult JSON"


def test_tools_registry_has_exactly_the_15_tools() -> None:
    assert mcp_server.TOOL_NAMES and len(mcp_server.TOOL_NAMES) == 15
    assert set(mcp_server.TOOL_NAMES) == EXPECTED_TOOLS


def test_mcp_tool_returns_scanresult_structure(fixture_apk) -> None:
    payload = mcp_server.TOOLS["inspect_apk"](path=str(fixture_apk))
    # Capability-phase shape: a manifest-less fake zip is honestly reported
    # (integrity + signing findings, tier raised to 2, exit-free).
    assert payload["schema_version"] == 1
    assert isinstance(payload["tier"], int) and 0 <= payload["tier"] <= 4
    entries = payload["ledger"]["entries"]
    assert entries, "ledger must enumerate every capability"
    assert all(entry["status"] in ("not_checked", "covered", "partial") for entry in entries)
    for finding in payload["findings"]:
        assert "verified" in finding
    assert payload["limits"]


def test_section_tool_envelope_carries_honesty_fields(fixture_apk) -> None:
    payload = mcp_server.TOOLS["list_components"](path=str(fixture_apk), exported_only=True)
    for field in ("tier", "limits", "ledger_gaps", "truncated", "data"):
        assert field in payload, f"MCP responses must carry '{field}'"
    assert isinstance(payload["tier"], int)
    assert payload["ledger_gaps"], "engine-backed capabilities without engines stay listed as gaps"


def test_masvs_tool_all_inconclusive_without_evidence(fixture_apk) -> None:
    report = mcp_server.TOOLS["masvs_score"](path=str(fixture_apk))
    controls = report["controls"]
    assert len(controls) == 24
    assert all(control["status"] == "inconclusive" for control in controls)
    assert all(control["evidence_id"] is None for control in controls)


def test_get_evidence_structured_miss() -> None:
    payload = mcp_server.TOOLS["get_evidence"](evidence_id="HBS-E-404")
    assert payload["found"] is False
    assert payload["reason"]


def test_equivalence_through_real_transport(fixture_apk) -> None:
    """The strongest form: through FastMCP's in-memory client transport the
    inspect_apk tool result must equal the direct scan JSON byte for byte."""
    import asyncio

    import pytest

    pytest.importorskip("fastmcp")
    from fastmcp import Client

    server = mcp_server.build_server()

    async def call():
        async with Client(server) as client:
            tools = await client.list_tools()
            result = await client.call_tool("inspect_apk", {"path": str(fixture_apk)})
            return tools, result

    tools, result = asyncio.run(call())
    assert len(tools) == 15

    direct = api.scan(fixture_apk, options=ScanOptions())
    direct_json = jsonr.render(direct)
    transport_json = json.dumps(result.data, indent=2, ensure_ascii=False)
    assert direct_json == transport_json, (
        "ScanResult JSON must be byte-identical through the MCP transport"
    )
