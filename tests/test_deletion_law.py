"""The Deletion Law (tests/test_deletion_law.py).

Delete mcp/ entirely (blocked from the import system together with fastmcp)
and the CLI still does 100% of the work. And vice versa: delete cli/ (with
typer and rich blocked) and the MCP server still does 100%.

Runs in subprocesses so sys.modules pollution cannot leak.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap

CLI_WITHOUT_MCP = textwrap.dedent(
    """
    import sys

    BLOCKED = ("heisenberg.mcp", "fastmcp")


    class Blocker:
        def find_spec(self, name, path=None, target=None):
            for blocked in BLOCKED:
                if name == blocked or name.startswith(blocked + "."):
                    raise ImportError("deletion-law: " + name + " is removed")
            return None


    sys.meta_path.insert(0, Blocker())

    from heisenberg.cli.main import app  # must import cleanly without mcp/fastmcp
    from typer.testing import CliRunner

    result = CliRunner().invoke(app, ["scan", sys.argv[1], "--format", "json"])
    assert result.exit_code == 0, result.output
    import json

    data = json.loads(result.stdout)
    assert data["schema_version"] == 1
    assert isinstance(data["tier"], int) and 0 <= data["tier"] <= 4
    assert data["ledger"]["entries"], "ledger must still enumerate capabilities"
    for finding in data["findings"]:
        assert "verified" in finding, "every finding must carry the verified flag"
    print("CLI-OK")
    """
)

MCP_WITHOUT_CLI = textwrap.dedent(
    """
    import sys

    BLOCKED = ("heisenberg.cli", "typer", "rich")

    class Blocker:
        def find_spec(self, name, path=None, target=None):
            for blocked in BLOCKED:
                if name == blocked or name.startswith(blocked + "."):
                    raise ImportError("deletion-law: " + name + " is removed")
            return None

    sys.meta_path.insert(0, Blocker())

    from heisenberg.mcp.server import TOOLS  # must import cleanly without cli/typer/rich

    payload = TOOLS["inspect_apk"](path=sys.argv[1])
    assert payload["schema_version"] == 1
    assert isinstance(payload["tier"], int) and 0 <= payload["tier"] <= 4
    assert payload["ledger"]["entries"]
    for finding in payload["findings"]:
        assert "verified" in finding
    print("MCP-OK")
    """
)

WEB_WITHOUT_CLI_MCP = textwrap.dedent(
    """
    import sys

    BLOCKED = ("heisenberg.cli", "heisenberg.mcp", "typer", "rich", "fastmcp")

    class Blocker:
        def find_spec(self, name, path=None, target=None):
            for blocked in BLOCKED:
                if name == blocked or name.startswith(blocked + "."):
                    raise ImportError("deletion-law: " + name + " is removed")
            return None

    sys.meta_path.insert(0, Blocker())

    # The web adapter must import and serve with cli/ AND mcp/ deleted.
    import json
    import threading
    import urllib.request

    from heisenberg.web.server import _build_server

    server = _build_server("127.0.0.1", 0, 8 * 1024 * 1024)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=30) as response:
        health = json.loads(response.read().decode())
    assert health["ok"] is True

    apk = open(sys.argv[1], "rb").read()
    boundary = "----deletion-law-boundary"
    crlf = chr(13) + chr(10)
    body = (
        "--" + boundary + crlf
        + 'Content-Disposition: form-data; name="file"; filename="x.apk"' + crlf + crlf
    ).encode() + apk + (crlf + "--" + boundary + "--" + crlf).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/scan",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        payload = json.loads(response.read().decode())
    assert payload["schema_version"] == 1
    assert isinstance(payload["tier"], int) and 0 <= payload["tier"] <= 4
    assert payload["ledger"]["entries"]
    for finding in payload["findings"]:
        assert "verified" in finding
    print("WEB-OK")
    """
)


def _run(snippet: str, fixture_apk) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", snippet, str(fixture_apk)],
        capture_output=True,
        text=True,
        timeout=180,
    )


def test_cli_works_with_mcp_and_fastmcp_deleted(fixture_apk) -> None:
    proc = _run(CLI_WITHOUT_MCP, fixture_apk)
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    assert "CLI-OK" in proc.stdout


def test_mcp_works_with_cli_and_typer_and_rich_deleted(fixture_apk) -> None:
    proc = _run(MCP_WITHOUT_CLI, fixture_apk)
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    assert "MCP-OK" in proc.stdout


def test_web_works_with_cli_and_mcp_deleted(fixture_apk) -> None:
    """Deletion law, third adapter: delete cli/ + mcp/ and the web UI still
    does 100% of the work over the same facade."""
    proc = _run(WEB_WITHOUT_CLI_MCP, fixture_apk)
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    assert "WEB-OK" in proc.stdout
