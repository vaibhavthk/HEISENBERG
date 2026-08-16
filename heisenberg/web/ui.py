"""The offline single-file web UI (web/ui.py).

One HTML document, no CDN, no external fonts, no tracking: the page is
served by the local server and talks only to it. Vanilla JS. The UI is
the third adapter: it renders the SAME JSON the CLI prints (byte for
byte - the Equivalence Law) without any analysis of its own.
"""

from __future__ import annotations

UI_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HEISENBERG - APK static analysis</title>
<style>
:root {
  --bg: #0b0e14; --panel: #12161f; --panel2: #171c27; --line: #232a38;
  --text: #d7dde8; --muted: #7d8799; --accent: #3ddc97; --accent2: #4f9cf9;
  --bad: #ff5d6c; --warn: #f5b445; --ok: #3ddc97; --info: #4f9cf9;
  --mono: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
header { display: flex; align-items: baseline; gap: 14px; padding: 18px 22px;
  border-bottom: 1px solid var(--line); }
header h1 { margin: 0; font-size: 20px; letter-spacing: 3px; color: var(--accent); }
header .tag { color: var(--muted); font-size: 12px; }
header .spacer { flex: 1; }
main { display: grid; grid-template-columns: 380px 1fr; min-height: calc(100vh - 64px); }
aside { border-right: 1px solid var(--line); padding: 18px; }
section { padding: 18px 22px; overflow-wrap: anywhere; }
.drop { border: 2px dashed var(--line); border-radius: 12px; padding: 26px 14px;
  text-align: center; color: var(--muted); cursor: pointer; transition: .15s; }
.drop.hot { border-color: var(--accent); color: var(--accent); }
.drop .big { font-size: 15px; color: var(--text); }
input[type=file] { display: none; }
button, .btn { background: var(--panel2); color: var(--text); border: 1px solid var(--line);
  border-radius: 8px; padding: 7px 12px; font-size: 13px; cursor: pointer; }
button:hover { border-color: var(--accent); }
.busy { display: none; margin-top: 14px; color: var(--info); font-size: 13px; }
h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 2px; color: var(--muted);
  margin: 26px 0 8px; }
h2:first-child { margin-top: 0; }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 14px; margin-bottom: 10px; }
.grid { display: grid; gap: 10px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th { text-align: left; color: var(--muted); font-weight: 600; padding: 6px 8px;
  border-bottom: 1px solid var(--line); font-size: 12px; }
td { padding: 6px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
tr:last-child td { border-bottom: none; }
code, .mono { font-family: var(--mono); font-size: 12px; }
.chip { display: inline-block; padding: 1px 8px; border-radius: 99px; font-size: 11px;
  font-family: var(--mono); border: 1px solid var(--line); }
.chip.t0, .chip.t1 { color: var(--muted); }
.chip.t2 { color: var(--warn); border-color: var(--warn); }
.chip.t3, .chip.t4 { color: var(--bad); border-color: var(--bad); }
.chip.critical { color: var(--bad); border-color: var(--bad); }
.chip.high { color: #ff8a63; border-color: #ff8a63; }
.chip.medium { color: var(--warn); border-color: var(--warn); }
.chip.low, .chip.none { color: var(--muted); }
.chip.covered { color: var(--ok); border-color: var(--ok); }
.chip.partial { color: var(--warn); border-color: var(--warn); }
.chip.not_checked { color: var(--muted); }
.chip.pass { color: var(--ok); border-color: var(--ok); }
.chip.fail { color: var(--bad); border-color: var(--bad); }
.chip.inconclusive { color: var(--info); border-color: var(--info); }
.verified { color: var(--ok); }
.unverified { color: var(--bad); }
.kv { display: grid; grid-template-columns: 160px 1fr; row-gap: 4px; font-size: 13px; }
.kv b { color: var(--muted); font-weight: 600; }
.tierbox { display: flex; gap: 16px; align-items: center; }
.tierbig { font-family: var(--mono); font-size: 42px; font-weight: 700; }
.tierbig.t2 { color: var(--warn); } .tierbig.t3, .tierbig.t0, .tierbig.t4 { color: var(--bad); }
.tierbig.t1 { color: var(--muted); }
.small { font-size: 12px; color: var(--muted); }
.limits li { color: var(--muted); font-size: 12px; margin-bottom: 3px; }
.evidence { color: var(--accent2); cursor: pointer; text-decoration: underline dotted; }
.runs li { padding: 7px 4px; border-bottom: 1px solid var(--line); cursor: pointer;
  list-style: none; font-size: 13px; }
.runs li:hover { color: var(--accent); }
.modal-bg { position: fixed; inset: 0; background: rgba(4,6,10,.7); display: none;
  align-items: center; justify-content: center; }
.modal { background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
  max-width: 780px; width: 92%; max-height: 84vh; overflow: auto; padding: 20px; }
pre { background: var(--bg); border: 1px solid var(--line); border-radius: 8px;
  padding: 10px; overflow: auto; font-size: 12px; }
.err { color: var(--bad); }
.empty { color: var(--muted); font-size: 13px; }
details summary { cursor: pointer; color: var(--info); font-size: 13px; }
#result { display: none; }
.mono-link { color: var(--accent2); text-decoration: underline dotted; cursor: pointer; }
</style>
</head>
<body>
<header>
  <h1>HEISENBERG</h1>
  <div class="tag">MASVS scanning with verified evidence &mdash; and the measured rate at which every rule lies.</div>
  <div class="spacer"></div>
  <div class="small" id="health">checking&hellip;</div>
</header>
<main>
  <aside>
    <div class="drop" id="drop">
      <div class="big">Drop an APK here</div>
      <div>or click to choose a file &middot; apk / aab / xapk</div>
    </div>
    <input type="file" id="file" accept=".apk,.aab,.xapk,.apkm,.apks,.zip">
    <div class="busy" id="busy">scanning &mdash; the pipeline is running&hellip;</div>
    <h2>Recent scans</h2>
    <ul class="runs" id="runs"><li class="empty">nothing scanned yet</li></ul>
    <h2>Engines</h2>
    <div id="engines"><div class="small">loading doctor&hellip;</div></div>
  </aside>
  <section id="wait">
    <h2>How this works</h2>
    <div class="card">
      The same deterministic core as <code>heisenberg scan</code> on your terminal:
      the POST below returns the <b>byte-identical JSON</b> the CLI prints
      (Equivalence Law, tested). No cloud, no uploads beyond this localhost
      server, no sample execution - static analysis with verified evidence only.
      Uploads live under the heisenberg cache dir.
    </div>
  </section>
  <section id="result"></section>
</main>
<div class="modal-bg" id="modal-bg"><div class="modal" id="modal"></div></div>
<script>
const $ = (sel) => document.querySelector(sel);
let LAST = null;

async function health() {
  try {
    const r = await fetch('/health'); const j = await r.json();
    $('#health').textContent = j.ok ? ('v' + j.version + ' · engines: ' + j.engines) : 'offline';
  } catch (e) { $('#health').textContent = 'server unreachable'; }
}

async function doctor() {
  try {
    const r = await fetch('/api/doctor'); const j = await r.json();
    const avail = j.engines.filter(e => e.available);
    $('#engines').innerHTML = avail.length
      ? avail.map(e => `<div class="small mono">${e.name} · ${e.capability} · ${e.licence}</div>`).join('')
      : '<div class="small">no external engines installed — the in-process core still analyses the sample</div>';
    $('#health').textContent = 'v' + j.heisenberg_version + ' · engines: ' + avail.length + '/' + j.engines.length;
  } catch (e) { $('#engines').innerHTML = '<div class="small">doctor unavailable</div>'; }
}

async function runs() {
  try {
    const r = await fetch('/api/runs'); const list = await r.json();
    $('#runs').innerHTML = list.length ? list.map(x =>
      `<li data-sha="${x.sha256}">
        <span class="chip t${x.tier}">T${x.tier}</span>
        <b>${x.package_name || x.path.split('/').pop() || x.sha256.slice(0, 12)}</b>
        <div class="small mono">${x.findings} findings · ${x.created_at} · full report</div>
      </li>`).join('') : '<li class="empty">nothing scanned yet</li>';
    document.querySelectorAll('#runs li').forEach(li => {
      li.onclick = () => window.open('/report?sha=' + li.dataset.sha, '_blank');
    });
  } catch (e) {}
}

function tierChip(t) { return `<span class="chip t${t}">T${t}</span>`; }
function sevChip(s) { return `<span class="chip ${s}">${s}</span>`; }
function statusChip(s) { return `<span class="chip ${s}">${s.replace('_', ' ')}</span>`; }
function esc(x) { return String(x == null ? '' : x).replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function rate(f) {
  if (!f.base_rate) return '<span class="small">not measured</span>';
  const b = f.base_rate;
  if (b.fires_on === 0) return `<span class="chip covered">fires 0/${b.corpus_size}</span>`;
  return `<span class="chip fail">fires ${b.fires_on}/${b.corpus_size} — liar, cannot raise tier</span>`;
}

function render(j) {
  LAST = j;
  const R = $('#result');
  const tier = j.tier;
  let h = `
    <div class="tierbox card">
      <div class="tierbig t${tier}">T${tier}</div>
      <div>
        <div>${esc(j.tier_reason)}</div>
        <div class="small mono">run ${j.run_id} · ${esc(j.created_at)} · schema v${j.schema_version}</div>
      </div>
    </div>
    <h2>Package</h2>
    <div class="card kv">
      <b>path</b><span class="mono">${esc(j.path)}</span>
      <b>sha256</b><span class="mono">${esc(j.sha256)}</span>
      ${j.package_name ? `<b>package</b><span class="mono">${esc(j.package_name)} ${esc(j.version_name || '')}</span>` : ''}
      ${j.container ? `<b>container</b><span class="mono">${esc(j.container.kind)} · ${j.container.entry_count == null ? '–' : j.container.entry_count} entries</span>` : ''}
      ${j.signer && j.signer.scheme ? `<b>signer</b><span class="mono">${esc(j.signer.scheme)} · ref ${esc(j.signer.reference_key || 'none')}</span>` : ''}
    </div>`;

  h += `<h2>Findings (${j.findings.length})</h2>`;
  if (!j.findings.length) {
    h += `<div class="card empty">no findings — nothing established</div>`;
  } else {
    h += `<div class="card"><table>
      <tr><th>id</th><th>rule / title</th><th>sev</th><th>verified</th><th>base rate</th><th>evidence</th></tr>
      ${j.findings.map(f => `<tr>
        <td class="mono small">${esc(f.id)}</td>
        <td><b>${esc(f.title)}</b><div class="small mono">${esc(f.rule)}</div>
            ${f.masvs && f.masvs.length ? `<div class="small mono">${f.masvs.map(esc).join(' ')}</div>` : ''}</td>
        <td>${sevChip(f.severity)}</td>
        <td>${f.verified ? '<span class="verified">verified</span>' : '<span class="unverified">unverified</span>'}</td>
        <td>${rate(f)}</td>
        <td>${f.evidence && f.evidence.artifact
             ? `<span class="evidence" data-id="ev-${String(f.id).toLowerCase()}">${esc(f.evidence.artifact)}:${f.evidence.location ? f.evidence.location.line : '?'}</span>`
             : '–'}</td>
      </tr>`).join('')}
    </table></div>`;
    h += `<div class="small">Engine findings cap their tier contribution at 2 — only verified source&ndash;sink evidence can demonstrate tier 3.</div>`;
  }

  if (j.ledger && j.ledger.entries) {
    const s = {};
    j.ledger.entries.forEach(e => s[e.status] = (s[e.status] || 0) + 1);
    h += `<h2>Coverage ledger (${s.covered || 0} covered · ${s.partial || 0} partial · ${s.not_checked || 0} not checked)</h2>
    <div class="card"><table>
      <tr><th>capability</th><th>status</th><th>why</th></tr>
      ${j.ledger.entries.map(e => `<tr>
        <td class="mono small">${esc(e.capability)}</td>
        <td>${statusChip(e.status)}</td>
        <td class="small">${esc(e.reason || '')} ${e.engines_tried && e.engines_tried.length ? '<span class="mono">[' + e.engines_tried.map(esc).join(', ') + ']</span>' : ''}</td>
      </tr>`).join('')}
    </table></div>`;
  }

  if (j.masvs && j.masvs.controls) {
    h += `<h2>MASVS v2.1 (${j.masvs.controls.filter(c => c.status === 'pass').length} pass / ${j.masvs.controls.filter(c => c.status === 'fail').length} fail / ${j.masvs.controls.filter(c => c.status === 'inconclusive').length} inconclusive)</h2>
    <div class="card"><table>
      <tr><th>control</th><th>group</th><th>status</th><th>evidence</th></tr>
      ${j.masvs.controls.map(c => `<tr>
        <td class="mono small">${esc(c.control_id)}</td>
        <td class="small">${esc(c.group)}</td>
        <td>${statusChip(c.status)}</td>
        <td class="small">${c.evidence_id ? '<span class="evidence" data-id="' + esc(c.evidence_id) + '">' + esc(c.evidence_id) + '</span>' : '–'}</td>
      </tr>`).join('')}
    </table></div>`;
  }

  const sections = [
    ['Permissions', j.permissions, p => `<tr><td class="mono small">${esc(p.name)}</td><td class="small">${p.declared ? '' : 'used but NOT declared'}${p.used === false ? ' · declared but never used' : ''}</td></tr>`],
    ['Endpoints', j.endpoints, e => `<tr><td class="mono small">${esc(e.raw)}</td><td class="small">${esc(e.scheme || '')}${e.scheme === 'http' || e.scheme === 'ws' ? ' · cleartext' : ''}</td></tr>`],
    ['Secrets (redacted)', j.secrets, s => `<tr><td class="mono small">${esc(s.type)}</td><td class="mono small">${esc(s.preview)} · ${esc(s.fingerprint)}</td></tr>`],
    ['SDKs / trackers', j.sdks, s => `<tr><td class="mono small">${esc(s.name)}</td><td class="small">${s.tracker ? 'tracker' : ''}</td></tr>`],
  ];
  for (const [title, rows, row] of sections) {
    if (!rows || !rows.length) continue;
    h += `<h2>${title} (${rows.length})</h2><div class="card"><table>${rows.map(row).join('')}</table></div>`;
  }

  if (j.engines_used && j.engines_used.length) {
    h += `<h2>Engines (${j.engines_used.filter(e => e.status === 'ok').length} ok / ${j.engines_used.filter(e => e.status === 'error').length} error)</h2>
    <div class="card"><table>
      <tr><th>capability</th><th>tool</th><th>status</th><th>took</th><th>licence</th></tr>
      ${j.engines_used.map(e => `<tr>
        <td class="mono small">${esc(e.capability)}</td>
        <td class="mono small">${esc(e.tool)}</td>
        <td>${statusChip(e.status)}</td>
        <td class="small">${e.duration_ms} ms</td>
        <td class="small">${esc(e.licence)}</td>
      </tr>`).join('')}
    </table></div>`;
  }

  h += `<h2>Limits (read them)</h2>
  <div class="card"><ul class="limits">${j.limits.map(l => `<li>${esc(l)}</li>`).join('')}</ul></div>`;
  h += `<div class="small card">Full standalone report: <span class="mono-link" id="full-report">open HTML report</span> ·
    raw JSON: <span class="mono-link" id="raw-json">view</span> (the exact bytes the CLI prints)</div>`;

  R.innerHTML = h;
  $('#wait').style.display = 'none';
  R.style.display = 'block';
  document.querySelectorAll('.evidence').forEach(el => {
    el.onclick = () => showEvidence(el.dataset.id);
  });
  const fr = $('#full-report'); if (fr) fr.onclick = () => window.open('/report?sha=' + j.sha256, '_blank');
  const rj = $('#raw-json'); if (rj) rj.onclick = () => {
    const blob = new Blob([JSON.stringify(j, null, 2)], {type: 'application/json'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'heisenberg-result.json'; a.click();
  };
}

async function showEvidence(id) {
  try {
    const r = await fetch('/api/evidence?id=' + encodeURIComponent(id));
    const j = await r.json();
    const m = $('#modal');
    if (!j.found) { m.innerHTML = `<h2>Evidence</h2><div class="err">${esc(j.reason)}</div>`; }
    else {
      m.innerHTML = `<h2>Evidence ${esc(id)}</h2>
      <div class="card kv">
        <b>finding</b><span class="mono">${esc(j.evidence.finding_id)}</span>
        <b>artifact</b><span class="mono">${esc(j.evidence.artifact)}</span>
        <b>entity</b><span class="mono">${esc(j.evidence.entity)}</span>
        <b>verified</b><span>${j.evidence.verified ? '<span class="verified">yes — re-hashed on disk</span>' : '<span class="unverified">no</span>'}</span>
        <b>hash</b><span class="mono small">${esc(j.evidence.snippet_hash)}</span>
      </div>
      ${(j.sections || []).map(s => `<h2>${esc(s[0])}</h2><pre>${esc(s[1])}</pre>`).join('')}`;
    }
    $('#modal-bg').style.display = 'flex';
  } catch (e) { alert('evidence fetch failed'); }
}
$('#modal-bg').onclick = (ev) => { if (ev.target.id === 'modal-bg') $('#modal-bg').style.display = 'none'; };

async function upload(file) {
  $('#busy').style.display = 'block';
  try {
    const form = new FormData();
    form.append('file', file, file.name);
    const r = await fetch('/api/scan', {method: 'POST', body: form});
    const text = await r.text();
    if (!r.ok) {
      let msg = text;
      try { msg = JSON.parse(text).error.message; } catch (e) {}
      alert('scan failed: ' + msg);
    } else {
      render(JSON.parse(text));
      runs();
    }
  } catch (e) { alert('upload failed: ' + e); }
  $('#busy').style.display = 'none';
}

const drop = $('#drop'), fileInput = $('#file');
drop.onclick = () => fileInput.click();
fileInput.onchange = () => fileInput.files[0] && upload(fileInput.files[0]);
['dragenter', 'dragover'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('hot'); }));
['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('hot'); }));
drop.addEventListener('drop', e => {
  const f = e.dataTransfer.files && e.dataTransfer.files[0];
  if (f) upload(f);
});

health(); doctor(); runs();
</script>
</body>
</html>"""


def render() -> str:
    """The complete UI document as one string."""
    return UI_HTML


__all__ = ["render"]
