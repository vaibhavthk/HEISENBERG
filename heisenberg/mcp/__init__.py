"""MCP adapters (heisenberg/mcp/) - L4b: FastMCP server.

Laws for this package (enforced by tests/test_layers.py + test_deletion_law.py):
  * tool functions are THIN: schema validation + serialisation + paging only
    - zero analysis, zero business logic; anything computed belongs in core/
    and is exposed via api.py;
  * imports ``api`` IN-PROCESS - no gateway, no daemon, no second install,
    no port for stdio mode;
  * responses are summary-first (<= 32 KiB) with ``truncated: true`` and a
    cursor; full payload via ``get_evidence(evidence_id, parent_id)``;
  * every response carries tier, verified, limits and ledger gaps so an
    agent cannot overclaim.
"""

from heisenberg.mcp import paging

__all__ = ["paging"]
