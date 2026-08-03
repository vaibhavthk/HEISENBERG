"""Tool schemas (mcp/schemas.py).

Pydantic models describing tool input/output contracts. FastMCP infers
input schemas from the typed function signatures in server.py; these
models document the response envelope and are used for validation when
strict checking is enabled. They import NOTHING from core/ or engines/.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel


class ToolEnvelope(BaseModel):
    """Every tool response carries the honesty fields an agent needs."""

    tier: int
    tier_reason: str | None = None
    limits: list[str] = []
    ledger_gaps: list[str] = []
    truncated: bool = False
    cursor: str | None = None
    data: dict[str, Any] | None = None


class InspectRequest(BaseModel):
    path: str


class ListComponentsRequest(BaseModel):
    path: str
    kind: str | None = None
    exported_only: bool = False


class TaintTraceRequest(BaseModel):
    path: str
    source: str | None = None
    sink: str | None = None


class AnalyzeFunctionRequest(BaseModel):
    path: str
    fqcn: str
    method: str | None = None


class MasvsScoreRequest(BaseModel):
    path: str
    group: str | None = None


class GetEvidenceRequest(BaseModel):
    evidence_id: str
    parent_id: str | None = None
    root: str | None = None


__all__ = [
    "AnalyzeFunctionRequest",
    "GetEvidenceRequest",
    "InspectRequest",
    "ListComponentsRequest",
    "MasvsScoreRequest",
    "TaintTraceRequest",
    "ToolEnvelope",
]
