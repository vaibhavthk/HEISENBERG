"""`heisenberg web` (cli/web.py) - the L4c adapter's process owner.

Lazy-imports heisenberg.web inside the command function (Deletion Law:
the CLI import graph never depends on the web layer at import time).
Binds 127.0.0.1 by default; --host exposes it deliberately.
"""

from __future__ import annotations

import typer


def run(
    host: str = typer.Option(
        "127.0.0.1", "--host", help="Bind address (default: localhost only)."
    ),
    port: int = typer.Option(8788, "--port", help="Port to listen on."),
    max_upload_mb: int = typer.Option(
        512, "--max-upload-mb", help="Upload cap in MiB (oversize answers 413)."
    ),
    browser: bool = typer.Option(
        False, "--browser/--no-browser", help="Open the UI in the default browser."
    ),
) -> None:
    """Serve the local web UI over the same facade (byte-identical JSON)."""
    from heisenberg.cli import rendering
    from heisenberg.web.server import DEFAULT_MAX_UPLOAD_MB, serve

    rendering.stdout_console.print(
        f"heisenberg web · http://{host}:{port} · upload cap {max_upload_mb} MiB"
    )
    rendering.stdout_console.print(
        "same core, same JSON as [bold]heisenberg scan --format json[/bold] - "
        f"defaults to {DEFAULT_MAX_UPLOAD_MB} MiB, no cloud, no sample execution"
    )
    if browser:
        import webbrowser

        webbrowser.open(f"http://{host}:{port}")

    from heisenberg import api

    rendering.stdout_console.print(f"cache dir: {api.cache_root()}")
    try:
        serve(host, port, max_upload_mb)
    except OSError as exc:
        rendering.fail_usage(f"could not serve on {host}:{port} - {exc}")
        raise typer.Exit(2) from exc
