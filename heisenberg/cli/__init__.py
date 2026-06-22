"""CLI adapters (heisenberg/cli/) - L4a: Typer + Rich.

Laws for this package (enforced by tests/test_layers.py):
  * calls api.* ONLY - never heisenberg.core or heisenberg.engines directly;
  * owns argument parsing, progress display, file writing and exit codes;
  * ``--format json`` prints ONLY JSON on stdout (no Rich decoration) so it
    pipes cleanly; diagnostics go to stderr;
  * exit codes: 0 clean, 1 gate failed, 2 usage or engine error. An engine
    failure NEVER exits 0.
"""

from heisenberg.cli.main import app, main

__all__ = ["app", "main"]
