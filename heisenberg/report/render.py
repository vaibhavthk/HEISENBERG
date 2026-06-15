"""Render dispatch (report/render.py).

``render(result, fmt)`` is the only entry the facade/adapters need. Unknown
formats raise ValueError (a usage error, not a crash).
"""

from __future__ import annotations

from heisenberg.models.options import OutputFormat
from heisenberg.models.result import ScanResult
from heisenberg.report import cyclonedx, html, jsonr, markdown, sarif


def render(result: ScanResult, fmt: OutputFormat) -> str:
    """Pure: Result -> str. Never writes files, never prints."""
    if fmt is OutputFormat.JSON:
        return jsonr.render(result)
    if fmt is OutputFormat.SARIF:
        return sarif.render(result)
    if fmt is OutputFormat.MARKDOWN:
        return markdown.render(result)
    if fmt is OutputFormat.HTML:
        return html.render(result)
    if fmt is OutputFormat.CYCLONEDX:
        return cyclonedx.render(result)
    raise ValueError(f"unknown output format: {fmt!r}")
