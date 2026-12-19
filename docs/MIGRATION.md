# HEISENBERG Migration Plan — legacy web-based APK analyzer → layered architecture

> Protocol taken verbatim from the project brief:
> 1. Unzip into `./legacy` and treat it as read-only.
> 2. Before changing anything, write `docs/MIGRATION.md`: every source file,
>    what it does, its target layer, and whether it is moved, split, rewritten
>    or dropped. Stop and wait for approval.
> 3. Run the old analyzer on sample APKs and save its outputs as golden files.
> 4. Build the skeleton, then migrate one capability at a time, comparing each
>    against the golden files.
> 5. Where this conflicts with "no scanner logic yet", migrating existing
>    logic is allowed; writing new scanner logic is not.
> 6. Report any licence conflicts and any LLM, network or database dependencies.

---

## STATUS: LEGACY RETRIEVED, INVENTORIED, CAPABILITY PHASE COMPLETE

The legacy zip (`https://files.catbox.moe/chptua.zip`) was retrieved and
unzipped into `legacy/` (read-only, never imported, never shipped). The
zip contained a PRIOR ITERATION of this project: the same five-layer
Python package in skeleton form **plus** a Next.js web workbench, a
Postgres database layer and a deterministic fake-finding generator.

**What the user approved next (this phase):** "use the ideas from the
reference repos and make it more advanced and better" — i.e. build the
real in-process analysis core (ideas-only from MIT/BSD references, zero
GPL code vendored, zero legacy logic copied beyond what the protocol
allows). That phase is now COMPLETE:

| capability family | status | module |
|---|---|---|
| binary AXML manifest parser | done, tested | `core/axml.py`, `core/manifest.py` |
| DEX string/type/method-ref parser | done, tested | `core/dex.py` |
| DER / PKCS#7 / signing-block reader | done, tested | `core/der.py`, `core/identity.py` |
| forged ZIP/AXML/DEX header indicators | done, tested | `core/integrity.py` |
| signer reference key (v1/v2/v3) | done, tested | `core/identity.py` |
| permissions-vs-APIs cross-check | done, tested | `core/privacy.py` |
| secret candidates (redacted by design) | done, tested | `core/secrets.py` |
| endpoint extraction | done, tested | `core/endpoints.py` |
| packer/obfuscation triage | done, tested | `core/triage.py` |
| SDK/tracker inventory + SBOM seed | done, tested | `core/privacy.py`, `core/sbom.py` |
| entry graph + threat model | done, tested | `core/threat.py` |
| YAML rules engine (13 starter rules) | done, tested | `core/rules/`, `data/rules/` |
| MASVS v2.1 24-control audit | done, tested | `core/masvs.py` |
| renderers: SARIF/HTML/MD/CycloneDX/JSON | done, tested | `report/` |
| evidence chain + verifier + paging | done, tested | `core/evidence.py`, `api.py`, `mcp/` |

111/111 tests green; goldens captured for four synthetic fixtures
(`scripts/golden_capture.py --compare` is a test).

---

## Step 1 — Inventory (every legacy file, no exceptions)

Legacy tree (115 files incl. build artifacts). Disposition per file:

### Python package `legacy/heisenberg/**` (the skeleton twin)

| legacy file | what it does | target layer | action | notes |
|---|---|---|---|---|
| `__init__.py` | version export | `heisenberg/__init__.py` | KEPT (ours newer) | ours exports api too |
| `api.py` | facade skeleton | `heisenberg/api.py` | REWRITTEN | ours now owns the full pipeline, caching, evidence index |
| `models/*.py` (5 files) | dataclasses | `heisenberg/models/` | KEPT + EXTENDED | ours adds ManifestInfo, SignerInfo, DexInfo, EntryGraph |
| `engines/*.py` (14 files) | subprocess adapters (stubs) | `heisenberg/engines/` | KEPT | identical contract; adapters remain honest stubs until engines install |
| `core/*.py` (23 files) | skeleton stubs | `heisenberg/core/` | KEPT + IMPLEMENTED | all capabilities now real in-process (see table above) |
| `core/rules/{loader,engine}.py` | YAML rule stubs | same | IMPLEMENTED | lazy PyYAML load, 13 shipped rules in `heisenberg/data/rules/` |
| `core/rules/rulegen.py` | smali→regex generator | same | KEPT | already real in ours |
| `report/*.py` (6 files) | renderers | `heisenberg/report/` | KEPT + IMPLEMENTED | sarif/html/markdown/cyclonedx/json all real now |
| `cli/*.py` (9 files) | Typer CLI | `heisenberg/cli/` | KEPT | exit codes, gates, formats already ours |
| `mcp/*.py` (5 files) | FastMCP adapter | `heisenberg/mcp/` | KEPT | 12→14 tools, paging; contract unchanged (ioc_scan, kev_match added in 0.3.0) |
| `web/app.py` | FastAPI placeholder | `heisenberg/web/` | DEFERRED | "web later" per doctrine; file is a 3-line placeholder |

### Next.js web workbench `legacy/src/**` + root config

| legacy file | what it does | target layer | action | notes |
|---|---|---|---|---|
| `src/app/page.tsx` | landing page (tool catalog, laws) | — | DROP | web UI is a later L4c adapter over `api.py` |
| `src/app/layout.tsx`, `globals.css` | shell + styles | — | DROP | same |
| `src/app/api/{health,scans,scans/[id],tools}/route.ts` | HTTP API routes | — | DROP | replaced by the facade + (later) `web/app.py` |
| `src/lib/generator.ts` | **deterministic fake-finding generator** (mulberry32 PRNG) | — | DROP | fabricating findings violates the evidence doctrine; must never migrate |
| `src/lib/tools.ts` | reference-project catalog (tools table) | `docs/ENGINES.md` | REWRITE | becomes documentation, not shipped code |
| `src/db/{index,schema}.ts` | drizzle ORM + Postgres schema | — | DROP | DB dependency removed: facade cache (sha256-keyed) replaces scan history |
| `drizzle.config.json`, `package.json`, `next.config.ts`, `tsconfig.json`, `postcss.config.mjs`, `eslint.config.mjs` | web build config | — | DROP | no web build in this repo |
| `docker/Dockerfile` | container build | `docker/Dockerfile` | MERGED | ours already ships one; legacy variant folded in |
| `action.yml` | GitHub Action | `action.yml` | MERGED | ours is the maintained copy |
| `.github/workflows/architecture.yml` | layer-law CI | `.github/workflows/` | KEPT | ours extends it with the full test suite |

### Assets, docs, artifacts

| legacy file | what it does | target layer | action | notes |
|---|---|---|---|---|
| `README.md`, `SKILL.md`, `skills/heisenberg-apk/SKILL.md` | docs | same paths | KEPT (ours newer) | ours carries the 7 agent rules |
| `docs/ARCHITECTURE.md` | layer laws | same | KEPT (ours newer) | ours gains "How this was verified" |
| `data/rules/masvs-crypto.yaml` | one YAML rule | `heisenberg/data/rules/masvs-crypto.yaml` | MOVED + EXTENDED | became 4 crypto rules + 9 more across 5 files |
| `tests/*.py` (6 files) | law tests | `tests/` | KEPT (ours newer) | ours extends to 111 tests |
| `tests/golden/fake.sarif.json` | legacy golden (empty results) | reference only | KEEP IN PLACE | schema-shape reference; our goldens live in `tests/golden/` and are produced by the real pipeline |
| `pyproject.toml` | packaging | root | KEPT (ours newer) | same entry point + extras |
| `heisenberg_apk.egg-info/**`, `.pytest_cache/**`, `.github` leftovers | build artifacts | — | DROP (not migrated, kept read-only) | — |

---

## Step 2 — Licence conflicts & dependency audit (rule 6)

**Licences — no conflicts:**
- Nothing from APKHunt (GPL-3.0) was vendored or ported; only the
  *coverage-ledger/entry-graph/jadx-retry* ideas were used.
- All shipped code is original, MIT-licensed. PyYAML (MIT) is the only
  optional runtime import inside `core` (lazy, rules engine only);
  Typer/Rich (MIT), FastMCP (Apache-2.0) stay in the adapter layer.
- GPL engines are only ever invoked as subprocesses (law-tested in
  `tests/test_licences.py`).

**LLM / network / database dependencies in legacy — reported and removed:**
- LLM: none in the legacy Python core (grep clean); the "AI/MCP" strings
  in `src/lib/tools.ts` were catalog text only. Our No-LLM law is AST-
  enforced (`tests/test_no_llm.py`).
- Database: legacy used **Postgres via drizzle/pg** (TypeScript side).
  Dropped; the facade cache (sha256-keyed workspaces + `result.json`
  persistence) replaces scan history with zero servers.
- Network: none in the legacy analyzer core; our core stays offline by
  default (`ScanOptions.offline=True`), enforced by layer tests.
- The fake-finding generator (`src/lib/generator.ts`) was a data-integrity
  hazard (fabricated severity/EPSS/KEV fields from a seeded PRNG) — dropped
  by design.

## Step 3 — Goldens

The legacy analyzer had no runnable analysis core to capture goldens
from; its golden (`legacy/tests/golden/fake.sarif.json`) is preserved as
a schema-shape reference. Our regression goldens are the deterministic
in-process pipeline's own outputs, captured for four synthetic fixtures
with REAL binary formats (binary AXML manifest, valid DEX with string
pool, PKCS#7 v1 signature with an openssl-generated pinned certificate,
a structural v2 signing block, forged-local-header and unsigned variants):

```
tests/golden/demo-good.apk.sarif.json    tests/golden/demo-bad.apk.sarif.json
tests/golden/unsigned.apk.sarif.json     tests/golden/forged-local.apk.sarif.json
(+ normalised ScanResult JSON per fixture)
```

`python3 scripts/golden_capture.py --compare` (run by `tests/test_golden.py`)
fails on any capability drift; goldens are updated deliberately via
`--capture`.


## STATUS (0.2.0): REAL ENGINE ADAPTERS + MEASURED RATES + WEB ADAPTER

The three "next natural steps" from the 0.1.0 README are delivered:

1. **Real engine adapters** — all 11 adapters invoke their tools with
   verified CLI flags, write workspace artifacts, and (for the
   finding-producing tools) feed verified, redacted findings into the
   normal pipeline via `core/engine_findings.py`. Tested with deterministic
   fake binaries on PATH (`tests/test_engines_real.py` — no real engine
   needed to prove the wiring).
2. **Measured base-rate corpus** — `heisenberg measure run/report/export`
   + `api.measure_corpus` + `core/rules/rates.py`: rates are measured, not
   invented; the overlay feeds `stage_rules` and the Tier Law keeps
   measured liars from ever raising the verdict.
3. **Web adapter** — `heisenberg web` (`heisenberg/web/`): stdlib-only
   http.server, bounded streaming multipart, offline single-file UI,
   byte-identical JSON through HTTP (Equivalence Law, tested), deletion-law
   variant for the third adapter.

None of the GPL reference projects' code is vendored; engines run as
subprocesses behind the capability contracts (`tests/test_licences.py`).

## STATUS (0.2.1): LIVE FIRE — real engines + measured corpus on real apps

0.2.0 wired the adapters with fake-binary contracts; 0.2.1 fired them for
real on a live-fire workstation:

- **11 engines installed and driven end-to-end** against a production
  F-Droid client APK: **10/10 engine capabilities `ok`**, engine findings
  verified against workspace artifacts. Real contracts corrected on the
  way: apkid has no `--version` flag (parsed from `-h` banner), quark's
  version hides behind an ASCII banner, quark needs its rules checkout and
  `--multi-process` crashes upstream (single-process ~147 s on a 9 MB DEX
  -> engine timeout raised to 300 s), pip-installed flare-capa embeds NO
  rules (`-r` discovery added: `$HEISENBERG_CAPA_RULES` and conventional
  paths).
- **Measured corpus: 10 legitimate F-Droid apps** (F-Droid client, K-9
  Mail, AntennaPod, KDE Connect, OpenCamera, NewPipe, Nextcloud,
  OpenKeychain, KISS, Termux) -> 13 rules measured, all fired rules
  flagged liars that can never raise the tier; overlay persisted and
  findings now carry the measured rate. CSV export in the deliverables.
- **Deterministic mode** (`HEISENBERG_HIDE_ENGINES` /
  `HEISENBERG_ENGINES_ALLOW`): the suite, the goldens and CI pin the
  zero-engine state regardless of what is installed — golden capture on
  an engine-equipped machine no longer bakes engine-version-dependent
  output into the goldens (that exact bug was caught live and fixed).
- **Run manifests carry redacted stdout/stderr excerpts** per engine and
  the ledger prints the first failure line: "see run manifest" always
  leads somewhere.

141 tests green; ruff clean.
