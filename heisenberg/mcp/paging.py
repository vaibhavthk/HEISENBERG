"""Paging (mcp/paging.py) - summary-first responses with 32 KiB cap."""

from __future__ import annotations

import json

LIMIT_BYTES = 32 * 1024


def _size(payload: object) -> int:
    return len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


def cap_payload(data: dict) -> tuple[dict, bool, str | None]:
    """Trim a payload to fit the summary-first budget.

    Returns (payload, truncated, cursor). The cursor is the evidence/finding
    id to fetch next via ``get_evidence``. Small payloads pass through
    UNTOUCHED - which is what keeps CLI/MCP byte-equivalence exact.
    """
    if _size(data) <= LIMIT_BYTES:
        return data, False, None

    findings = data.get("findings")
    if isinstance(findings, list):
        keep: list = []
        for finding in findings:
            candidate = dict(data)
            candidate["findings"] = keep + [finding]
            candidate["truncated"] = True
            if _size(candidate) > LIMIT_BYTES - 512:
                break
            keep.append(finding)
        cursor = keep[-1]["id"] if keep else None
        trimmed = dict(data)
        trimmed["findings"] = keep
        trimmed["truncated"] = True
        trimmed["cursor"] = cursor
        trimmed["total_findings"] = len(findings)
        return trimmed, True, cursor

    # Unknown shape: hard-trim sections list defensively.
    trimmed = dict(data)
    for key in ("sections", "children", "entries"):
        if isinstance(trimmed.get(key), list) and trimmed[key]:
            trimmed[key] = trimmed[key][:10]
    trimmed["truncated"] = True
    return trimmed, True, None


def ledger_gaps(result_dict: dict) -> list[str]:
    """Capability ids not fully covered - the honesty list."""
    entries = result_dict.get("ledger", {}).get("entries", [])
    return [entry.get("capability") for entry in entries if entry.get("status") != "covered"]


def envelope(result_dict: dict, data: dict) -> dict:
    """Standard response envelope: tier, limits, ledger gaps, data."""
    return {
        "tier": result_dict.get("tier"),
        "tier_reason": result_dict.get("tier_reason"),
        "limits": result_dict.get("limits", []),
        "ledger_gaps": ledger_gaps(result_dict),
        "truncated": False,
        "cursor": None,
        "data": data,
    }
