"""HTML renderer (report/html.py) - self-contained, offline report page.

One static HTML file: no external assets, no CDN, no scripts. The entry
graph is rendered as inline SVG computed here (pure string building -
report layers never execute anything). Secret values are redacted by
design: only type + fingerprint + preview ever reach this renderer.
"""

from __future__ import annotations

import html

from heisenberg.models.result import TIER_LABELS, ScanResult, Tier

_TIER_CLASS: dict[Tier, str] = {
    Tier.T0: "t0",
    Tier.T1: "t1",
    Tier.T2: "t2",
    Tier.T3: "t3",
    Tier.T4: "t4",
}

_STATUS_CLASS = {"covered": "ok", "partial": "warn", "not_checked": "gap"}


def _escape(value: object) -> str:
    return html.escape(str(value))


def _kv(label: str, value: object) -> str:
    if value is None:
        return ""
    return f"<div class=\"kv\"><span>{_escape(label)}</span><b>{_escape(value)}</b></div>"


def _entry_graph_svg(result: ScanResult) -> str:
    """Inline SVG of the exported-component entry graph (offline)."""
    graph = result.entry_graph
    if not graph or not graph.nodes:
        return ""
    nodes = graph.nodes
    width, row_height = 640, 74
    height = max(180, row_height * (len(nodes) + 1))
    rows: list[str] = []
    positions: dict[str, tuple[int, int]] = {}
    for i, node in enumerate(nodes):
        x, y = 320, 60 + i * row_height
        positions[node.node_id] = (x, y)
        risk = _escape(node.risk or "")
        cls = "node" + (" risk" if node.risk else "")
        label = _escape(node.label)
        rows.append(
            f'<g transform="translate({x},{y})">'
            f'<rect x="-190" y="-22" width="380" height="44" rx="8" class="{cls}"/>'
            f'<text text-anchor="middle" y="-4" class="nlabel">{label}</text>'
            f'<text text-anchor="middle" y="12" class="nrisk">{risk}</text>'
            "</g>"
        )
    edges: list[str] = []
    for edge in graph.edges:
        src = positions.get(edge.source)
        dst = positions.get(edge.target)
        if not src or not dst:
            continue
        # source nodes that are intent:/link: pseudo-nodes sit left of the root
        if edge.source.startswith(("intent:", "link:")):
            x1, y1 = 120, dst[1] - 22
            rows.append(
                f'<g transform="translate({x1},{y1})">'
                f'<text class="ilabel">{_escape(edge.source.split(":", 1)[1])}</text>'
                "</g>"
            )
            edges.append(
                f'<line x1="{x1 + 60}" y1="{y1 + 4}" x2="{dst[0] - 190}" y2="{dst[1]}" class="edge"/>'
            )
        else:
            x1, y1 = src
            edges.append(
                f'<line x1="{x1}" y1="{y1 + 22}" x2="{dst[0]}" y2="{dst[1] - 22}" class="edge"/>'
            )
    return (
        f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" '
        f'role="img" aria-label="entry graph">'
        + "".join(edges) + "".join(rows) + "</svg>"
    )


def _findings_table(result: ScanResult) -> str:
    rows = []
    for finding in result.findings:
        if finding.suppressed:
            continue
        base_rate = finding.base_rate
        rate = "not measured" if base_rate is None else f"{base_rate.fires_on}/{base_rate.corpus_size} legit"
        evidence = finding.evidence
        loc = "-"
        if evidence is not None:
            loc = evidence.artifact
            if evidence.location is not None and evidence.location.line is not None:
                loc += f"#L{evidence.location.line}"
        sev = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
        rows.append(
            "<tr>"
            f"<td><code>{_escape(finding.id)}</code></td>"
            f"<td>{_escape(finding.rule)}</td>"
            f"<td>{_escape(finding.title)}</td>"
            f"<td class=\"sev-{_escape(sev)}\">{_escape(sev)}</td>"
            f"<td>{'yes' if finding.verified else 'NO'}</td>"
            f"<td><code>{_escape(loc)}</code></td>"
            f"<td>{_escape(rate)}</td>"
            "</tr>"
        )
    if not rows:
        return "<p class='empty'>No findings. Nothing established by this scan's capability set.</p>"
    return (
        "<table><thead><tr><th>id</th><th>rule</th><th>title</th><th>severity</th>"
        "<th>verified</th><th>evidence</th><th>base-rate</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
    )


def _ledger_table(result: ScanResult) -> str:
    rows = []
    for entry in result.ledger.entries:
        cls = _STATUS_CLASS.get(entry.status, "gap")
        rows.append(
            f"<tr><td><code>{_escape(entry.capability)}</code></td>"
            f"<td class=\"{cls}\">{_escape(entry.status)}</td>"
            f"<td>{_escape(entry.reason or '-')}</td></tr>"
        )
    return (
        "<table><thead><tr><th>capability</th><th>status</th><th>reason</th></tr></thead><tbody>"
        + "".join(rows) + "</tbody></table>"
    )


def _masvs_grid(result: ScanResult) -> str:
    if not result.masvs:
        return ""
    cells = []
    for control in result.masvs.controls:
        cells.append(
            f"<div class=\"masvs {control.status}\">"
            f"<span class=\"cid\">{_escape(control.control_id)}</span>"
            f"<span class=\"cst\">{control.status}</span>"
            f"<span class=\"cnote\" title=\"{_escape(control.note or '')}\">{_escape(control.note or '')}</span>"
            "</div>"
        )
    return f"<div class=\"masvs-grid\">{''.join(cells)}</div>"


def _inventory(result: ScanResult) -> str:
    sections: list[str] = []

    if result.permissions:
        rows = "".join(
            f"<tr><td><code>{_escape(p.name)}</code></td>"
            f"<td>{_escape(p.protection_level or '-')}</td>"
            f"<td>{'used' if p.used else 'not observed'}</td></tr>"
            for p in result.permissions
        )
        sections.append(
            "<h2>Permissions</h2><table><thead><tr><th>permission</th><th>level</th><th>usage</th></tr></thead><tbody>"
            + rows + "</tbody></table>"
        )

    if result.components:
        rows = "".join(
            f"<tr><td><code>{_escape(c.name)}</code></td><td>{_escape(c.kind)}</td>"
            f"<td>{'exported' if c.exported else '-'}</td>"
            f"<td>{_escape(c.export_reason or '-')}</td>"
            f"<td>{_escape(', '.join(c.intent_actions) or '-')}</td></tr>"
            for c in result.components
        )
        sections.append(
            "<h2>Components</h2><table><thead><tr><th>component</th><th>kind</th><th>exported</th>"
            "<th>reason</th><th>actions</th></tr></thead><tbody>" + rows + "</tbody></table>"
        )

    if result.endpoints:
        rows = "".join(
            f"<tr><td><code>{_escape(e.raw)}</code></td><td>{_escape(e.scheme)}</td>"
            f"<td>{_escape(e.host or '-')}</td></tr>"
            for e in result.endpoints
        )
        sections.append(
            "<h2>Endpoints</h2><table><thead><tr><th>endpoint</th><th>scheme</th><th>host</th></tr></thead><tbody>"
            + rows + "</tbody></table>"
        )

    if result.secrets:
        rows = "".join(
            f"<tr><td>{_escape(s.type)}</td><td><code>{_escape(s.fingerprint)}</code></td>"
            f"<td>{_escape(s.preview)}</td><td>{_escape(s.severity or '-')}</td></tr>"
            for s in result.secrets
        )
        sections.append(
            "<h2>Secrets (redacted by design)</h2><table><thead><tr><th>type</th><th>fingerprint</th>"
            "<th>preview</th><th>severity</th></tr></thead><tbody>" + rows + "</tbody></table>"
        )

    if result.sdks:
        rows = "".join(
            f"<tr><td>{_escape(s.name)}</td><td>{_escape(s.kind or '-')}</td>"
            f"<td>{'tracker' if s.tracker else '-'}</td><td>{_escape(s.evidence or '-')}</td></tr>"
            for s in result.sdks
        )
        sections.append(
            "<h2>SDK inventory</h2><table><thead><tr><th>sdk</th><th>kind</th><th>tracker</th>"
            "<th>evidence</th></tr></thead><tbody>" + rows + "</tbody></table>"
        )
    return "".join(sections)


def render(result: ScanResult) -> str:
    tier = result.tier
    limits = "".join(f"<li>{_escape(limit)}</li>" for limit in result.limits)
    graph_svg = _entry_graph_svg(result)
    graph_section = f"<h2>Entry graph (exported attack surface)</h2>{graph_svg}" if graph_svg else ""
    masvs_section = f"<h2>MASVS audit</h2>{_masvs_grid(result)}" if result.masvs else ""
    signer = result.signer
    signer_line = ""
    if signer is not None:
        signer_line = (
            _kv("signer scheme", signer.scheme)
            + _kv("signer certificate", signer.cert_subject)
            + _kv("reference key", signer.reference_key)
        )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Heisenberg report - {_escape(result.path)}</title>
<style>
 body {{ font-family: system-ui, -apple-system, sans-serif; margin: 1.5rem auto; max-width: 64rem; color: #14161a; background: #fafbfc; }}
 h1, h2 {{ border-bottom: 2px solid #e1e4e8; padding-bottom: .3rem; }}
 .tier {{ padding: 1rem 1.5rem; border-radius: 8px; color: #fff; font-size: 1.15rem; margin: 1rem 0; }}
 .t0 {{ background: #555; }} .t1 {{ background: #2a6f2a; }}
 .t2 {{ background: #b8860b; }} .t3 {{ background: #b03030; }} .t4 {{ background: #8b0000; }}
 .meta {{ display: flex; flex-wrap: wrap; gap: .4rem 2rem; margin: .8rem 0; }}
 .kv {{ font-size: .9rem; color: #444; }} .kv span {{ margin-right: .4rem; }}
 table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; background: #fff; }}
 th, td {{ border: 1px solid #d8dde2; padding: 6px 10px; text-align: left; font-size: .88rem; }}
 th {{ background: #f0f2f4; }}
 .ok {{ color: #1a7f37; font-weight: 600; }} .warn {{ color: #b8860b; font-weight: 600; }}
 .gap {{ color: #b03030; font-weight: 600; }}
 .sev-critical {{ color: #8b0000; font-weight: 700; }} .sev-high {{ color: #b03030; font-weight: 700; }}
 .sev-medium {{ color: #b8860b; font-weight: 600; }} .sev-low {{ color: #555; }}
 .empty {{ color: #666; font-style: italic; }}
 .masvs-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: .5rem; margin: 1rem 0; }}
 .masvs {{ border: 1px solid #d8dde2; border-left-width: 5px; border-radius: 6px; padding: .5rem .7rem; background: #fff; font-size: .85rem; }}
 .masvs.pass {{ border-left-color: #1a7f37; }} .masvs.fail {{ border-left-color: #b03030; }}
 .masvs.inconclusive {{ border-left-color: #999; }}
 .cid {{ display: block; font-weight: 600; }} .cst {{ display: inline-block; font-size: .78rem; margin: .15rem 0; padding: 0 .4rem; border-radius: 4px; color: #fff; background: #888; }}
 .masvs.pass .cst {{ background: #1a7f37; }} .masvs.fail .cst {{ background: #b03030; }}
 .cnote {{ display: block; color: #666; font-size: .75rem; }}
 svg .node {{ fill: #eef4ff; stroke: #4a72b8; }} svg .node.risk {{ fill: #fff2ee; stroke: #c05040; }}
 svg .nlabel {{ font-size: 12px; text-anchor: middle; }}
 svg .nrisk {{ font-size: 10px; fill: #a04030; text-anchor: middle; }}
 svg .ilabel {{ font-size: 10px; fill: #666; }}
 svg .edge {{ stroke: #9ab; stroke-width: 1.4; marker-end: none; }}
 code {{ font-family: ui-monospace, monospace; font-size: .84rem; background: #f2f4f6; padding: 1px 4px; border-radius: 3px; }}
</style>
</head>
<body>
<h1>Heisenberg scan report</h1>
<div class="meta">
{_kv("target", result.path)}
{_kv("sha256", result.sha256)}
{_kv("package", result.package_name)}
{_kv("version", result.version_name)}
{_kv("container", result.container.kind if result.container else None)}
</div>
{signer_line}
<div class="tier {_TIER_CLASS[tier]}">Evidence Tier {tier.value} - {TIER_LABELS.get(tier, 'unknown')}</div>
<p class="reason"><b>Reason:</b> {_escape(result.tier_reason)}</p>
<h2>Findings</h2>
{_findings_table(result)}
{graph_section}
{_inventory(result)}
{masvs_section}
<h2>Coverage ledger</h2>
{_ledger_table(result)}
<h2>Limits</h2>
<ul>{limits}</ul>
</body>
</html>"""
