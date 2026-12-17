# HEISENBERG Architecture

> Core doctrine: **The CLI is the product. MCP is a thin adapter. The core knows
> nothing about either.** The deterministic core must be usable as a plain Python
> library with zero CLI and zero MCP present. No API key, no daemon, one install.

Python 3.11+ · MIT · One deterministic core, three adapters (CLI, MCP, web).

---

## The five layers

```
┌───────────────────────────────────────────────────────────────────────┐
│ L4  ADAPTERS      cli/ (Typer)   mcp/ (FastMCP)   web/ (http.server)   │
│                   Parse input → call L3 → render. NO analysis here.   │
├───────────────────────────────────────────────────────────────────────┤
│ L3  FACADE        heisenberg/api.py                                   │
│                   inspect_package() scan() masvs() diff() evidence()   │
│                   THE ONLY public entry. Caching, run manifest,      │
│                   progress callbacks. Every adapter goes through it.  │
├───────────────────────────────────────────────────────────────────────┤
│ L2  RENDERERS     report/  html · sarif · json · markdown · cyclonedx │
│                   Pure: Result → str. No file writing. No printing.   │
├───────────────────────────────────────────────────────────────────────┤
│ L1  CORE          core/   Pure deterministic analysis. No I/O beyond    │
│                   reading a path. No print(). No argparse. No json     │
│                   to stdout. In: dataclasses/paths. Out: dataclasses.  │
├───────────────────────────────────────────────────────────────────────┤
│ L0  ENGINES       engines/  subprocess adapters ONLY                   │
│                   jadx · apktool · apkid · androguard · semgrep ·      │
│                   quark · floss · syft · grype · trufflehog · capa     │
│                   Never imported as libraries. Never linked.          │
└───────────────────────────────────────────────────────────────────────┘
                              ↓ models/
                    shared dataclasses (Finding, Evidence,
                    Tier, Component, ScanResult, ScanOptions)
```

## The dependency law (hard, tested)

| Layer | MAY import | MUST NEVER import |
|---|---|---|
| `models/` | stdlib only (+ siblings inside `models/`) | anything else from `heisenberg/` |
| `engines/` (L0) | `models`, stdlib, `subprocess` | `core`, `api`, `cli`, `mcp`, `report` |
| `core/` (L1) | `models`, `engines`, stdlib | `api`, `cli`, `mcp`, `report`, `typer`, `rich`, `fastmcp`, `subprocess` |
| `report/` (L2) | `models`, stdlib | `core`, `api`, `cli`, `mcp`, `engines` |
| `api.py` (L3) | `models`, `core`, `engines`, `report` | `cli`, `mcp`, `typer`, `rich`, `fastmcp` |
| `cli/` (L4a) | `api`, `models`, `report`, `typer`, `rich` (+ lazy `mcp`/`web` for `heisenberg mcp` / `heisenberg web`) | `core` directly, `engines` directly |
| `mcp/` (L4b) | `api`, `models`, `report`, `fastmcp` | `core` directly, `engines` directly |
| `web/` (L4c) | `api`, `models`, `report`, stdlib `http.server` ONLY (no new deps) | `core` directly, `engines` directly |

The law is enforced by `tests/test_layers.py`, which builds the real import
graph with Python's `ast` module (all imports count, including function-local
lazy imports) and fails with the offending file and forbidden import named.

Additional enforced invariants:

- `core/` is silent: no `print(`, no `sys.exit`, no `argparse`/`click`/`typer`/
  `fastmcp`/`requests` (AST-level scan).
- `subprocess` appears only under `engines/` — a stray engine invocation in
  core is a layering bug.
- No network libraries anywhere in the deterministic layers
  (`models`, `engines`, `core`, `report`, `api`).
- `androguard` (Apache-2.0) is the single documented in-process library
  exception, confined to `engines/androguard_engine.py`, so it can be swapped
  to a subprocess later without touching any other layer.

## The four laws

### 1. The Deletion Law

Delete `mcp/` entirely and `heisenberg scan` still does 100% of the work.
Delete `cli/` and the MCP server still does 100%. Delete BOTH `cli/` and
`mcp/` and the web UI still does 100% (`tests/test_deletion_law.py` runs
all three directions in subprocesses with the layers literally blocked from
the import system). `heisenberg mcp` / `heisenberg web` are CLI subcommands
(the CLI owns process lifecycle), but `cli/mcp_cmd.py` / `cli/web.py` import
the adapter modules lazily inside the command function, so the CLI import
graph never depends on MCP, fastmcp or the web layer.

### 2. The Equivalence Law

The same APK with the same options through CLI, through MCP AND through
`POST /api/scan` on the web server produces **byte-identical** `ScanResult`
JSON. This holds because:

- both adapters serialise through exactly one canonical renderer
  (`report/jsonr.py`),
- the facade caches results keyed by (sha256, options-hash), so the MCP tool
  call (or the web upload) returns the same run the CLI produced,
- MCP tools and web routes contain no analysis of their own — only
  validation, serialisation and paging/upload handling.

### 3. The No-Daemon Law

MCP imports `api` in-process. No gateway, no port, no second install for stdio
mode. (`hexforge-gateway` needs a running Gateway; we do not. Say so loudly.)
`heisenberg mcp` = stdio; `heisenberg mcp --http --port 8788` = streamable
HTTP when you want it. Both started BY the CLI, one entry point.

### 4. The No-LLM Law

`grep -rE "openai|anthropic|litellm|google.generativeai|mistralai|cohere|ollama" heisenberg/`
returns nothing, and `tests/test_no_llm.py` enforces it at AST level: no
imports, no identifiers, not even string mentions. The scanner never calls a
model; the agent (yours, via MCP) does the explaining over verified evidence.

## Capability contracts (engines/registry.py)

A capability string maps to an ordered list of adapters:

```
java.decompile    → jadx → apktool → androguard
smali.extract     → apktool → androguard
packer.identify   → apkid
manifest.parse    → androguard
taint.rules       → semgrep
behaviour.rules   → quark
secrets.detect    → trufflehog
sbom.generate     → syft
cve.scan          → grype
native.capabilities → capa
native.strings    → floss
```

Requesting `java.decompile` tries jadx, then apktool, then androguard. If all
fail the capability returns a structured `EngineUnavailable(capability,
tried=[...])` — never an exception that looks like success. jadx disappearing
means `java.decompile` still answers through apktool.

Engines are invoked via `subprocess.run` with timeout, captured stdout/stderr
and a recorded `{tool, version, argv, exit_code, duration_ms}` in the run
manifest. GPL/AGPL engines (apkid GPL-3.0, quark GPL-3.0, trufflehog
AGPL-3.0, semgrep LGPL-2.1) are subprocess-only; `tests/test_licences.py`
fails the build if any of them were imported in-process, and `heisenberg
doctor` reports every engine's licence.

## The facade surface (L3)

```python
from heisenberg import api

api.inspect_package(path, *, options: ScanOptions) -> ScanResult
api.scan(path, *, options: ScanOptions, progress=None) -> ScanResult
api.masvs(path, *, group, options) -> MasvsReport
api.diff(old, new, *, options) -> DiffResult
api.evidence(evidence_id, *, root, parent_id=None) -> EvidencePayload
api.doctor() -> DoctorReport
api.rulegen(smali_fragment) -> RuleGenResult          # CLI rule-gen support
api.baseline_accept(finding_id, *, reason) -> BaselineRecord
api.baseline_list() -> tuple[BaselineRecord, ...]
```

The facade owns: the workspace/cache dir (keyed by APK sha256 + options hash),
the run manifest, engine discovery, progress callbacks, structured errors
(`HeisenbergError` → CLI exit 2). It returns dataclasses only — never rendered
strings, never prints, never exits. Adapters get none of that.

CLI subcommands (`scan diff batch mcp doctor skill rule-gen baseline`) call
`api.*` only. Where a subcommand needed something the facade lacked, the
facade was extended (`rulegen`, `baseline_*`) — the adapters never reach into
`core/`.

## The 15 MCP tools (L4b)

`inspect_apk · list_components · find_secrets · find_endpoints · check_crypto
· check_network · taint_trace · analyze_function · check_sdk · check_native ·
masvs_score · get_evidence · ioc_scan · kev_match · epss_match`

Each tool is a thin wrapper: call `api.*`, serialise through
`report/jsonr.py`, page through `mcp/paging.py`. Responses are summary-first
(≤ 32 KiB) with `truncated: true` and a cursor; full payload via
`get_evidence(evidence_id, parent_id)`. Every response includes tier,
verified, limits and ledger gaps so an agent cannot overclaim. The tools are
plain functions at module level so they can be imported and invoked without
fastmcp installed (Deletion Law); `build_server()` registers the very same
functions on FastMCP.

## Verdict model

Evidence Tier 0–4 is the headline verdict, never a score alone:

| Tier | Meaning |
|---|---|
| 4 | Known harmful (signature / KEV match) |
| 3 | Harmful behaviour **demonstrated** (verified source→sink path, no sanitiser) |
| 2 | Built to evade inspection (packer, forged headers, anti-analysis) |
| 1 | Nothing established (default) |
| 0 | Could not be examined (parse failure, encrypted, unreadable) |

Tier laws (enforced in `tests/test_tier_law.py`):

1. A rule whose `base_rate.fires_on > 0` may NEVER raise the tier.
2. An unverified finding may never raise the tier above 2.

Every finding carries an `Evidence` object (artifact, entity, line,
snippet_hash); `verified: true` may only be set by `core/evidence.py`'s
verifier, which re-reads the artifact and re-hashes the cited line.

## How this was verified

| Law / invariant | Enforcing test | Status |
|---|---|---|
| Dependency matrix (layers) | `tests/test_layers.py::test_dependency_matrix` | PASS |
| models/ stdlib-only | `tests/test_layers.py::test_models_import_stdlib_only` | PASS |
| core/ silence (no print/sys.exit/argparse) | `tests/test_layers.py::test_core_is_silent` | PASS |
| subprocess only in engines/ | `tests/test_layers.py::test_subprocess_only_inside_engines` | PASS |
| no network libs in deterministic layers | `tests/test_layers.py::test_no_network_libraries_...` | PASS |
| androguard confined to its adapter | `tests/test_layers.py::test_androguard_library_confined...` + `tests/test_licences.py` | PASS |
| Deletion Law (both directions) | `tests/test_deletion_law.py` (subprocess import blockers) | PASS |
| Equivalence Law (incl. real MCP transport) | `tests/test_equivalence.py` | PASS |
| No-LLM Law | `tests/test_no_llm.py` (AST + text scan) | PASS |
| Licence hygiene | `tests/test_licences.py` (declared licences, no in-process GPL, doctor reports) | PASS |
| Tier law (base-rate + unverified caps) | `tests/test_tier_law.py` | PASS |
| Evidence verifier re-hashing | `tests/test_evidence.py` | PASS |
| SARIF 2.1.0 structural compliance | `tests/test_renderers.py::test_sarif_structural_compliance` | PASS |
| Cache round-trip byte stability | `tests/test_renderers.py::test_hydrator_round_trip_is_byte_stable` | PASS |
| Redaction law (no plaintext secret in any renderer/tool/page) | `tests/test_redaction.py` | PASS |
| Binary format parsers (AXML/DEX/DER roundtrips + rejects) | `tests/test_binary_formats.py` | PASS |
| In-process capability families vs known fixture facts | `tests/test_pipeline.py` | PASS |
| Forged-header / duplicate-entry / trailing-junk indicators | `tests/test_integrity_specials.py` | PASS |
| Evidence tamper detection (verifier re-reads + re-hashes) | `tests/test_integrity_specials.py::test_evidence_verification_detects_tampering` | PASS |
| CLI end-to-end (subprocess: purity, gates 0/1/2, reports, doctor, mcp, baseline, diff) | `tests/test_cli_e2e.py` | PASS |
| MCP tool surface (redaction, paging, honesty envelopes) | `tests/test_mcp_tools.py` | PASS |
| Golden regression on deterministic fixtures | `tests/test_golden.py` + `scripts/golden_capture.py --compare` | PASS |

Run them all: `pip install -e .[dev,mcp] && pytest tests/`.

## Capability-phase status (current)

The in-process analysis core is REAL and zero-engine: with no jadx, no
apktool, no androguard installed, `heisenberg scan` still delivers, with
verified evidence for every finding:

- binary AXML manifest parsing (package, permissions, components, export
  reasoning, debuggable/allowBackup/cleartext flags),
- DEX string/type/method-reference surface parsing,
- signer identity: v1 JAR (PKCS#7) + v2/v3 signing block structure, signer
  certificate subject/serial, and the stable reference key,
- forged ZIP local-header/central-directory mismatch indicators, hidden
  data after the EOCD, duplicate entries, content-magic forgeries,
- permissions-vs-APIs cross-check in both directions, SDK/tracker
  inventory (Exodus-style fingerprints), SBOM seed,
- secret candidates (redacted by design - plaintext never leaves the core),
- endpoint extraction incl. cleartext detection,
- packer/obfuscation triage (APKiD-style, in-process fallback),
- entry graph + STRIDE-style threat annotations (rendered as inline SVG),
- a 13-rule YAML starter ruleset (MASVS-mapped),
- the MASVS v2.1 24-control audit (fail only on evidence, pass only on
  verified manifest facts, otherwise inconclusive),
- renderers: JSON, SARIF 2.1.0, HTML (offline), Markdown, CycloneDX 1.5.

Engine-backed rows (decompile, taint, CVE, native deep analysis) remain
honest `not_checked` ledger entries until engines are installed; the
registry contracts and adapters are in place and law-tested. See
`docs/MIGRATION.md` for the legacy inventory and the engine plan.


## The engine harvest (L0 -> L1 -> L3 flow)

```
engines/<tool>.py        subprocess run() -> artifacts under <workspace>/engines/<tool>/
                         (stdout.raw.txt preserved COMPLETE - evidence cites it)
core/engine_findings.py  pure parsers: raw text -> EngineHarvest
                         (dump lines masked through the secret-pattern table +
                          Findings citing engines/<tool>/findings.txt line N)
api.py stage_engine_findings()  facade reads the artifact, calls the parser,
                         writes the masked dump, feeds findings into the
                         normal correlate -> verify -> tier pipeline
```

Laws of the harvest:

* REDACTION BY DESIGN — every dump line is masked before it becomes
  evidence; engine version banners (free text an engine prints) are
  redacted at the facade (`_safe_engine_text`) before entering any result;
* HONEST TIERS — engine findings cap `tier_contribution` at 2 (behaviour
  correlation / capability matches are indication, not demonstrated
  dataflow; tier 3 needs verified source->sink evidence);
* UNMEASURED RATES — engine findings carry `base_rate=None`; a number is
  never invented;
* TRUTHFUL STATUS — adapters report `ok | skipped | error`; a timeout or a
  crash is an `error` (partial ledger row, CI exit code 2), an unmet
  prerequisite (semgrep without decompiled sources, capa with no `.so`) is
  an honest `skipped`, never an error and never a fake success.

## The measured base-rate loop

```
heisenberg measure run CORPUS/ --label legit-2026
    -> api.measure_corpus: scan every app (same cached pipeline)
    -> core/rules/rates.aggregate: per-rule fires_on / corpus_size
    -> cache base-rates.json (the overlay)
scan() stage_rules -> _apply_measured_rates(specs) reads the overlay
    -> findings carry BaseRate(fires_on, corpus_size, measured_at)
    -> tier law: fires_on > 0 can never raise the Evidence Tier
```

## The web adapter (L4c) surface

| Route | Purpose |
|---|---|
| `GET /` | the offline single-file UI (no CDN, no external refs) |
| `GET /health` · `/api/doctor` | engine presence / licences |
| `GET /api/runs` | recent cached scans (`api.recent_runs`) |
| `GET /api/evidence?id=` | paged evidence detail (`api.evidence`) |
| `GET /report?sha=` | standalone HTML report for a cached scan |
| `POST /api/scan` | multipart upload -> `api.scan` -> **canonical JSON** |

Bounded streaming multipart (no `cgi`), upload cap (413 structured),
filename sanitisation, no filesystem routes — the UI and the API answers
are the same bytes the CLI prints.
