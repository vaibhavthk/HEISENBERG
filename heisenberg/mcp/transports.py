"""Transports (mcp/transports.py) - stdio + streamable HTTP.

Both are started BY the CLI (``heisenberg mcp``), so the CLI owns the
process lifecycle and the package has exactly one entry point.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover - import-time only for typing
    from fastmcp import FastMCP


def run_stdio(server: FastMCP) -> None:
    """Stdio transport (default). No gateway, no daemon, no port."""
    server.run(transport="stdio", show_banner=False)


def run_http(server: FastMCP, *, host: str = "127.0.0.1", port: int = 8788) -> None:
    """Streamable HTTP transport (``--http --port``)."""
    server.run(transport="http", host=host, port=port)
