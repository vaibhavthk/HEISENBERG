"""Renderers (report/) - L2: pure ``Result -> str``.

Laws for this package (enforced by tests/test_layers.py):
  * render(result, fmt) -> str; never writes files, never prints;
  * may import models and stdlib only - never core/api/cli/mcp;
  * callers decide what to do with the bytes.
"""

from heisenberg.report.cyclonedx import render as render_cyclonedx
from heisenberg.report.html import render as render_html
from heisenberg.report.jsonr import render as render_json
from heisenberg.report.markdown import render as render_markdown
from heisenberg.report.render import render
from heisenberg.report.sarif import render as render_sarif

__all__ = [
    "render",
    "render_cyclonedx",
    "render_html",
    "render_json",
    "render_markdown",
    "render_sarif",
]
