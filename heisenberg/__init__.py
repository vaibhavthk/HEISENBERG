"""HEISENBERG - deterministic Android APK static analysis.

Doctrine: the CLI is the product, MCP is a thin adapter, the core knows
nothing about either. The deterministic core is usable as a plain Python
library with zero CLI and zero MCP present.

This package exports exactly two names: ``__version__`` and ``api``.
Importing ``heisenberg`` never pulls in Typer, Rich or FastMCP.
"""

from __future__ import annotations

# NOTE: __version__ is defined BEFORE the api import on purpose. Modules in
# report/ legitimately read it while heisenberg/__init__ is still executing,
# so the attribute must exist on the partially-initialised package.
__version__ = "0.3.1"

from heisenberg import api  # noqa: E402  (deliberately after __version__)

__all__ = ["__version__", "api"]
