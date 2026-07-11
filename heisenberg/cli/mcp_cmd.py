"""`heisenberg mcp` (cli/mcp_cmd.py) - start the MCP server.

The CLI owns the process lifecycle: ``heisenberg mcp`` starts the stdio
transport; ``--http --port`` starts the streamable HTTP transport. The MCP
server imports the facade IN-PROCESS - no gateway, no daemon, no second
install, no port needed for stdio mode.

fastmcp is imported LAZILY inside this module's functions so the CLI (and
the whole package) imports cleanly without the [mcp] extra installed.
"""

from __future__ import annotations

import typer


def run(
    http: bool = typer.Option(False, "--http", help="Serve streamable HTTP instead of stdio."),
    host: str = typer.Option("127.0.0.1", "--host", help="HTTP listen host."),
    port: int = typer.Option(8788, "--port", help="HTTP listen port."),
    list_tools: bool = typer.Option(
        False, "--list-tools", help="Print the tool names and exit."
    ),
) -> None:
    """Start the HEISENBERG MCP server (15 tools over the facade)."""
    from heisenberg.cli import rendering

    # Import the server module (does NOT import fastmcp at module level).
    from heisenberg.mcp import server as mcp_server

    if list_tools:
        for name in mcp_server.TOOL_NAMES:
            rendering.stdout_console.print(name)
        raise typer.Exit(0)

    try:
        instance = mcp_server.build_server()
    except ImportError as exc:
        rendering.fail_usage(
            f"MCP extras are not installed ({exc}); run: pip install 'heisenberg-apk[mcp]'"
        )
        return

    from heisenberg.mcp import transports

    if http:
        transports.run_http(instance, host=host, port=port)
    else:
        transports.run_stdio(instance)
