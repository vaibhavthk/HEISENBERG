"""Redaction law (tests/test_redaction.py).

The plaintext of a detected secret never leaves the core - not in any
renderer, not in MCP tool payloads, not in paged evidence context.
"""

from __future__ import annotations

from heisenberg import api
from heisenberg.mcp import server as mcp_server
from heisenberg.models.options import OutputFormat, ScanOptions
from heisenberg.report import render as render_result

SECRET_VALUES = (
    "AKIAIOSFODNN7EXAMPLE",
    "sk_live_" + "abcdefabcdefabcdefabcdef",
    "ghp_16Characters0123456789",
    "-----BEGIN RSA PRIVATE KEY-----",
)


def _scan(bad_fixture):
    return api.scan(bad_fixture, options=ScanOptions())


def test_no_secret_value_in_any_renderer(demo_bad_apk) -> None:
    result = _scan(demo_bad_apk)
    assert result.secrets, "fixture must contain secret candidates"
    for fmt in OutputFormat:
        out = render_result(result, fmt)
        for value in SECRET_VALUES:
            assert value not in out, f"{fmt.value} renderer leaked {value[:12]!r}"


def test_no_secret_value_in_result_json_doc(demo_bad_apk) -> None:
    result = _scan(demo_bad_apk)
    out = render_result(result, OutputFormat.JSON)
    for value in SECRET_VALUES:
        assert value not in out


def test_no_secret_value_in_mcp_payloads(demo_bad_apk) -> None:
    for tool_name in ("inspect_apk", "find_secrets", "check_network"):
        payload = mcp_server.TOOLS[tool_name](path=str(demo_bad_apk))
        text = repr(payload)
        for value in SECRET_VALUES:
            assert value not in text, f"tool {tool_name} leaked {value[:12]!r}"


def test_evidence_paging_redacts_context(demo_bad_apk) -> None:
    result = _scan(demo_bad_apk)
    for chain in result.evidence_chains:
        payload = api.evidence(chain.evidence_id, root=None, parent_id=None)
        if not payload.found:
            continue
        for _section, content in payload.sections:
            for value in SECRET_VALUES:
                assert value not in content, f"evidence paging leaked {value[:12]!r}"


def test_secret_fingerprint_is_sha256_prefix(demo_bad_apk) -> None:
    result = _scan(demo_bad_apk)
    for secret in result.secrets:
        assert len(secret.fingerprint) == 12
        int(secret.fingerprint, 16)  # hex
        assert secret.verified_live is None
