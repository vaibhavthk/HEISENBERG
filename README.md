# HEISENBERG

> *MASVS scanning with verified evidence — and the measured rate at which every rule lies.*
>
> *"Breaking bad APKs, one evidence at a time." · "I am the one who scans."*

Android APK static analysis. Python 3.11+. MIT. Deterministic, offline,
LLM-free core; CLI-first; MCP-thin; web-local.

> **One deterministic Python core. Three adapters — a CLI that is the
> product, an MCP server and a local web UI, each a thin layer over the
> same facade — in the same process, in the same install. Delete any one
> of the three and the others still do 100% of the work.**

---

## The 60-second version

```bash
pip install -e .                 # core + CLI (no AI, no daemon, no uploads)
heisenberg doctor                # which engines are present, with licences
heisenberg scan app.apk          # human summary: tier, findings, ledger
heisenberg scan app.apk --format json | jq .tier
heisenberg scan app.apk --format sarif,json -o report/
heisenberg scan app.apk --fail-on high --min-tier 3   # CI gate: 0/1/2
```

```bash
heisenberg web                      # localhost UI: drag & drop -> byte-identical JSON
heisenberg measure run corpus/ --label legit-2026   # measured base-rate corpus
heisenberg measure run corpus/ --no-engines         # fast scope: in-process rules only
```

```bash
# deterministic mode: pin the zero-engine state (tests, goldens, CI diffs)
HEISENBERG_HIDE_ENGINES=1 heisenberg scan app.apk   # engines hidden, whatever is installed
HEISENBERG_ENGINES_ALLOW=apkid,jadx heisenberg scan app.apk   # ...except these
```

```bash
pip install 'heisenberg-apk[mcp]'        # adds only the MCP adapter deps
claude mcp add --scope user heisenberg -- heisenberg mcp   # that's the whole setup
```

No gateway. No daemon. No port for stdio mode. No API key. The MCP server is
the same facade in the same process — the same APK through the CLI, through
MCP **and through the web UI** returns **byte-identical** JSON (tested,
including through the MCP transport and through the HTTP multipart upload).

## The verdict is a Tier, never a score alone

| Tier | Meaning |
|---|---|
| 4 | Known harmful (signature / KEV match) |
| 3 | Harmful behaviour **demonstrated** (verified source→sink path, no sanitiser) |
| 2 | Built to evade inspection (packer, forged headers, anti-analysis) |
| 1 | Nothing established (default) |
| 0 | Could not be examined (parse failure, encrypted, unreadable) |

Every finding carries verifiable evidence (artifact, entity, line, snippet
hash) and a `verified` flag that was actually re-checked against the file on
disk. Every finding carries its rule's measured `base_rate` — "fired on
3/201 legitimate apps" — or an honest `null` when not yet measured. A rule
that fires on legitimate apps can never raise the tier (enforced by test).
Every scan outputs a **Coverage Ledger**: what was checked, what was partial,
what was not checked and why. INCONCLUSIVE is a first-class answer.

## Phase status: PRODUCTION-READY CANDIDATE — verified release (0.3.1)

0.3.1 is the production-hardening release: FIRST EPSS scores joined the
CVE-enrichment path (scan-time note, prioritisation never tier, 15 MCP
tools), cache identity now includes engine-mode AND dataset state, and the
seven-point production review is executed by `scripts/verify_release.py`
(fresh install in a clean venv, engine hang/crash timeout handling, missing
engines, heavy-app failure isolation, EPSS import-failure hardening — a
corrupt/truncated feed previously killed every scan, now a structured error —
plus CI on the release commit). The tier-3 capability that earns the verdict:

The architecture laws, CLI, MCP, web, the deterministic in-process core
and the 11 real engine adapters are complete and live-fired (0.2.1 below).
0.3.0 delivers the three steps that make the verdict earn its name:

1. **SootUp — true source→sink tier-3 evidence.** A JVM taint runner
   (SootUp 4.0.0, LGPL-2.1, subprocess-only like semgrep) runs an
   interprocedural **IFDS dataflow analysis** over the APK's own DEX:
   sources/sinks/sanitisers mirror the in-process catalogues, the taint
   flows through locals, call arguments, library results and constructor
   receivers, and **a sanitiser on the path kills it**. Each verified
   path becomes the ONE engine finding allowed to raise the tier to 3 —
   an unverified path caps at 2 like any other claim, and a measured
   liar path can never raise the tier at all. Live-fired: a planted
   leak reaches tier 3 through the full pipeline; the 25 717-class
   F-Droid client completes in ~62 s with bounded memory (the naive
   full-graph propagation OOMs at 2.4 GB — the shipped taint-scoped
   propagation is the fix); clean apps stay clean, and KISS launcher's
   clipboard→storage paths became the first measured liar tier-3 rule.
2. **A 130-app measured corpus (production base rates).** The F-Droid
   corpus grew 10 → 130 legitimate apps (724 MB, deterministic
   namespace-spread selection, sha256-verified downloads) and
   `heisenberg measure run` recorded 19 rules' production rates
   (cleartext-URL: 114/130 = the classic 88% liar; obfuscation 36%,
   MD5 38%, external storage 58%). The SootUp taint rules were measured
   on a 44-app engine-scoped sample with `--merge` (the wide pass; a
   16-app first pass seeded it): storage/log taint
   paths fire on 2/16 legitimate apps — measured liars, tier-capped by
   law — while the network-taint rule never fired on legitimate apps
   and stays unmeasured (honest `null`), preserving tier 3 for
   exfiltration-shaped paths. `measure export --format csv` ships the rates —
   the 0.3.0 production measurements live in `measurements/` (base rates
   + the 130-app corpus manifest with sha256s, both in the repo).
3. **CISAGov public data, integrated with its own honesty rules.**
   The 496-repo CISAGov organisation was reviewed; three integrations
   survived: `heisenberg kev update` (CISA KEV snapshot via the
   cisagov/kev-data mirror; CVE findings are marked `[CISA KEV]`,
   severity escalated, **tier contribution never moves** — KEV lists
   exploitation in the wild, not in your app), `heisenberg
   vulnrichment import` (SSVC/CVSS/CWE context on CVE findings),
   `heisenberg ioc scan` + MCP `ioc_scan` (operator-supplied IoC hash
   lists: whole-file match → tier 4, embedded artifact → tier 2, no
   match → tier 1 "this list only" — **no bundled hashes ever**).
   Thorium / Detection_Rules / Malcolm / NAVV were reviewed and
   deliberately not integrated (docs/ENGINES.md has the reasons).

Also new: `measure run --merge` (multi-scope corpora, largest-corpus
wins), engine findings now carry measured base rates when measured (the
Tier Law binds engine rules too — enforced by test), doctor reports the
sootup/kev/vulnrichment/epss state, 15 MCP tools.

### 0.2.1 — the in-process core, live-fired (no engines needed)

With **no external engine installed** — no jadx, no apktool, no androguard —
`heisenberg scan` already delivers, with verified evidence on every finding:

- **binary AXML manifest parsing** — package, version, permissions,
  components with honest export reasoning, debuggable / allowBackup /
  cleartext flags (own chunk parser, no androguard needed);
- **DEX surface parsing** — string pool, type descriptors, method
  references, straight from `classes*.dex` bytes;
- **signer identity** — v1 JAR (PKCS#7) + v2/v3 APK Signing Block
  structure, certificate subject/serial, and the **reference key**
  (sha256 of the signer cert: stable identity across rebuilds);
- **forged-container indicators** — local-header vs central-directory
  mismatch, duplicate entries, hidden data after the EOCD, content-magic
  forgeries (the NetForensiq forged-header idea);
- **permissions-vs-APIs cross-check** — used-not-declared and
  declared-not-used (the apkAnalyzer idea, upgraded to the DEX surface);
- **secret candidates, redacted by design** — plaintext never leaves the
  core: type + fingerprint + masked preview only, in every renderer and
  every MCP response (enforced by `tests/test_redaction.py`);
- **endpoint extraction** with cleartext detection;
- **packer / obfuscation triage** (360 Jiagu, Bangcle, ijiami, Tencent
  Legu, ... fingerprints — APKiD-style, in-process fallback);
- **SDK / tracker inventory** (Exodus-style fingerprints) + CycloneDX
  SBOM seed;
- **entry graph + threat model** — exported attack surface with
  STRIDE-style annotations, rendered as an inline SVG in the HTML report;
- **YAML rules engine** — 13 starter MASVS-mapped rules shipped
  (`heisenberg/data/rules/`), PyYAML (MIT), lazy-loaded;
- **MASVS v2.1 24-control audit** — FAIL only on evidence, PASS only from
  verified manifest facts, otherwise INCONCLUSIVE (never a silent pass);
- **renderers** — JSON, SARIF 2.1.0 (GitHub Code Scanning ready),
  offline single-file HTML, Markdown, CycloneDX 1.5.

Engine-backed capabilities (jadx decompilation, taint tracing, CVE/EPSS
enrichment, native .so deep analysis) remain honest `not_checked` ledger
rows until engines are installed — the capability contracts and adapters
are in place and degrade gracefully. The legacy inventory and engine plan
live in `docs/MIGRATION.md`; the reference project catalogue (ideas only,
no GPL vendoring) in `docs/ENGINES.md`.

### 0.2.1 — live fire: 11 real engines + a measured corpus on real apps

0.2.0 shipped the adapters with fake-binary contracts. This release fired
them for real:

- **11 engines on one workstation** (jadx 1.5.1, apktool 2.11.1,
  androguard 4.1.4, apkid 3.2.0, semgrep 1.190.0, quark 26.12.1,
  trufflehog 3.101.0, syft 1.58.0, grype 0.124.0, capa 10.0.0, floss 3.2.0)
  against a **production F-Droid client APK: 10/10 engine capabilities
  `ok`** — jadx decompiled the real 9 MB DEX, semgrep ran taint rules over
  the real sources, APKiD/quark/grype/syft/trufflehog/capa/floss all
  produced verified, redacted findings. Every engine finding is
  re-verified against its workspace artifact like any other finding.
- **Measured base rates on a real corpus**: 10 legitimate F-Droid apps
  (F-Droid client, K-9 Mail, AntennaPod, KDE Connect, OpenCamera,
  NewPipe, Nextcloud, OpenKeychain, KISS Launcher, Termux) measured with
  `heisenberg measure run --no-engines` — 13 rules measured, every fired
  rule flagged a liar that can never raise the tier (cleartext-URL fired
  on 10/10 legitimate apps — the classic base-rate lie, now measured).
  New scans carry the measured rate on every finding instead of `null`.
- **Five live-fire hardening fixes**: truthful version contracts
  (apkid `-h` banner, quark's banner line, library engines via
  importlib.metadata), capa `-r` rules discovery (pip builds do not embed
  rules), engine timeout 120→300 s (quark needs ~147 s on a 9 MB DEX,
  measured), redacted stdout/stderr excerpts in the run manifest + the
  ledger's first failure line ("see run manifest" now always leads
  somewhere), and `HEISENBERG_HIDE_ENGINES`/
  `HEISENBERG_ENGINES_ALLOW` deterministic mode pinning the zero-engine
  state for tests, goldens and CI — engine installs can no longer drift
  test or golden output.

### 0.2.0 — the three natural next steps, delivered

1. **REAL engine adapters** (all 11, `heisenberg/engines/`). Every adapter
   invokes its tool with a verified CLI contract — jadx auto→simple→per-DEX
   retry chain (APKHunt logic), apkid `--json`, apktool `d`, trufflehog
   `filesystem --json --no-verification`, quark `-a -o`, semgrep over jadx
   sources with our shipped rule pack, syft cyclonedx-json, grype json,
   capa/floss per `.so` — writes artifacts under `engines/<tool>/` in the
   workspace and reports a truthful status: `ok | skipped | error` (an
   engine error never looks like clean — exit 2). `core/engine_findings.py`
   turns raw engine output into Findings whose evidence cites the masked
   `engines/<tool>/findings.txt` dump and is re-verified on disk like every
   other finding. Engine findings cap their tier contribution at 2 — only
   verified source→sink evidence reaches 3. Free-text engine output
   (version banners) is redacted at the facade.
2. **Measured base-rate corpus** (`heisenberg measure`). `measure run
   CORPUS_DIR --label legit-2026` scans a corpus of known-legitimate apps,
   records per-rule `fires_on/corpus_size`, persists the overlay the rules
   engine reads — findings then carry the MEASURED rate, and a measured
   liar can never raise the tier (law already enforced). `measure report`
   flags liars; `measure export --format csv` feeds CI.
3. **Web adapter** (`heisenberg web --port 8788`, `heisenberg/web/`).
   stdlib `http.server` only — zero new dependencies. Bounded streaming
   multipart upload (no `cgi`), drag & drop offline UI, evidence paging,
   recent runs, standalone HTML report route. POST /api/scan returns the
   byte-identical JSON the CLI prints (Equivalence Law through HTTP,
   tested); redaction holds across the boundary; oversize answers 413.

## Architecture (the short version)

```
L4  cli/ (Typer)     mcp/ (FastMCP, 15 tools)     web/ (stdlib http.server)
L3  api.py — THE facade: caching, run manifest, progress, structured errors
L2  report/ — pure renderers: json · sarif · markdown · html · cyclonedx
L1  core/ — pure deterministic analysis, no I/O beyond reading a path
L0  engines/ — subprocess adapters ONLY (GPL engines isolated by test)
     models/ — shared dataclasses, stdlib only
```

Four laws, all enforced by tests, not promises:

1. **Deletion Law** — delete `mcp/` (or `web/`) and the CLI still does 100% of the work; vice versa.
2. **Equivalence Law** — same APK, same options → byte-identical JSON from CLI, MCP *and* the web route.
3. **No-Daemon Law** — MCP imports the facade in-process; stdio needs no gateway/port/second install.
4. **No-LLM Law** — no LLM vendor import anywhere in the scanner, enforced at AST level.

See `docs/ARCHITECTURE.md` for the layer diagram, the dependency matrix, the
capability contracts (jadx→apktool→androguard) and the test that enforces each law.

## CLI surface

```bash
heisenberg scan app.apk [--format json,sarif,markdown,html,cyclonedx] [-o DIR]
                         [--fail-on none|low|medium|high|critical] [--min-tier N]
                         [--show-base-rates] [--masvs GROUP] [--offline] [--capabilities ...]
heisenberg diff v1.apk v2.apk            # container + tier + finding deltas
heisenberg batch apks/ --fail-on high --csv results.csv
heisenberg doctor [--format json|human]  # engines, versions, licences, cache, MCP deps
heisenberg web [--host 127.0.0.1] [--port 8788] [--max-upload-mb 512]
heisenberg measure run corpus/ --label legit-2026   # measured base-rate corpus
heisenberg measure run corpus/ --no-engines          # fast scope: in-process rules only
heisenberg measure run sample/ --capabilities taint.dataflow --merge  # engine-scoped sample
heisenberg measure report [--format json]            # liars flagged
heisenberg measure export --format csv -o rates.csv
heisenberg kev update [--source cisa|kev-data|FILE]  # CISA KEV snapshot (offline from here)
heisenberg kev show | kev match CVE-2026-1234        # snapshot provenance + lookup
heisenberg epss update [--source feed|FILE]          # FIRST EPSS scores (offline from here)
heisenberg epss show | epss match CVE-2026-1234       # feed provenance + lookup
heisenberg vulnrichment import <checkout>            # SSVC/CVSS/CWE index from a local clone
heisenberg ioc scan app.apk --list iocs.txt          # operator IoC hash list: tier 4/2/1
heisenberg mcp [--http --port 8788] [--list-tools]
heisenberg skill install                 # installs SKILL.md to ~/.claude/skills/
heisenberg rule-gen --from-smali frag.smali   # smali → rebuild-proof regex + self-test
heisenberg baseline accept HBS-2026-0042 --reason "reviewed"  # recorded suppression
```

### Exit codes (scan / batch)

| code | meaning |
|---|---|
| `0` | Scan completed. Coverage limitations are reported in the ledger and verdict, never hidden — a tier-0 verdict on a plain zip or an engine `skipped` row still exits 0 because the file itself WAS examined. |
| `1` | Security gate failed: a finding at/above `--fail-on`, or the evidence tier at/above `--min-tier`. Suppressed findings never fire the gate. |
| `2` | Scan/input error or operational failure: an engine ran and failed (timeout/crash — honest `error` row), or the input itself could not be examined (invalid or unknown container). |

Input validation is engine-INDEPENDENT: a corrupt or unreadable APK exits `2`
whether zero or all twelve engines are installed — it must never look like a
completed clean scan. In `batch` one bad file costs the whole run exit `2`
while every other app is still scanned and recorded.

### Results cache (automatic invalidation)

Scan results are cached under `~/.cache/heisenberg` keyed by the APK digest,
options, the available-engine set, and the imported dataset state (KEV /
vulnrichment / EPSS). Installing or removing a specialist engine changes the
cache key automatically — the next scan of the same APK re-runs with the new
engine set. No manual cache clearing is ever needed; `--engine-timeout` and
deterministic-mode pins also produce distinct cache identities.

## Engines (all optional, graceful degradation)

| engine | capability | licence |
|---|---|---|
| jadx | java.decompile (1st) | Apache-2.0 |
| apktool | smali + resources (2nd) | Apache-2.0 |
| androguard | manifest/DEX (3rd, library exception) | Apache-2.0 |
| apkid | packer triage | GPL-3.0 (subprocess only) |
| semgrep | taint rules | LGPL-2.1 (subprocess only) |
| sootup | interprocedural source→sink dataflow (tier-3 evidence) | LGPL-2.1 (subprocess only) |
| quark | behaviour rules | GPL-3.0 (subprocess only) |
| trufflehog | secrets | AGPL-3.0 (subprocess only) |
| syft / grype | SBOM + CVE (EPSS/KEV) | Apache-2.0 |
| capa / floss | native .so capabilities + strings | Apache-2.0 |

Missing engine → structured ledger row, never a crash. `java.decompile`
still answers if jadx disappears (apktool, then androguard).
Deterministic mode (`HEISENBERG_HIDE_ENGINES=1`) pins the zero-engine
state — doctor says so instead of lying "not installed"; individual
engines can be re-enabled via `HEISENBERG_ENGINES_ALLOW=apkid,jadx,...`.

## MCP setup (the whole trend)

```bash
claude mcp add --scope user heisenberg -- heisenberg mcp
```

15 tools: `inspect_apk · list_components · find_secrets · find_endpoints ·
check_crypto · check_network · taint_trace · analyze_function · check_sdk ·
check_native · masvs_score · get_evidence · ioc_scan · kev_match ·
epss_match`. Responses are summary-first
(≤ 32 KiB) with `truncated` + cursor; detail via `get_evidence(evidence_id,
parent_id)`. Every response carries tier, verified, limits and ledger gaps
so the agent cannot overclaim. `skills/heisenberg-apk/SKILL.md` ships the 7
agent rules (`heisenberg skill install`).

## Positioning

*APKHunt scans but can't explain. HexForge explains but doesn't score
security. Heisenberg scores MASVS and explains with verified evidence — and
tells you how often each rule lies.* vs MobSF (500 rules, no confidence, no
base rates, no MCP), QARK (dead since Jan 2024), REA (not a scanner —
complementary), jadx-ai-mcp (JADX only, no MASVS/SBOM/gate).

## What we deliberately did NOT build

No AI in the scanner (test-enforced). No cloud, no uploads, no dynamic
execution, no database. The agent — your Claude Code / Codex / Cursor — does
the explaining over verified evidence, under its own key.

## Limits (measured claims, not prose)

- Static analysis only: the sample is never executed; runtime behaviour is
  never observed or implied.
- Skeleton phase: capabilities listed as not-checked in the ledger until the
  legacy migration lands (docs/MIGRATION.md).
- Base rates ship as `null` until the measurement harness runs on a real
  corpus — a number is never invented. (A 10-app F-Droid corpus has been
  measured on the live-fire workstation; ship your own corpus for rates
  that match your population.)

## Development

```bash
pip install -e .[dev,mcp]
pytest tests/        # 170 architecture/law/engine/web tests
ruff check heisenberg tests scripts
```

CI (`.github/workflows/architecture.yml`) runs the law tests on every push —
the architecture cannot rot. Docker: `docker/docker/Dockerfile`. GitHub Action:
`action.yml`.

## Production readiness — verified, not claimed

Before calling a release production-ready, run the verification harness and
keep its evidence:

```bash
setsid nohup python3 scripts/verify_release.py > /tmp/hbverify.log 2>&1 &
```

It executes the seven-point release review on the ACTUAL release commit and
fails loudly on any gap:

| check | evidence produced |
|---|---|
| V1 metadata + repo URLs | pyproject version/URLs/licence; `doctor` agrees |
| V2 fresh install | wheel built from the release tree → offline install into a clean venv (python 3.13) → doctor/scan/gates/MCP on a zero-engine, zero-dataset clean box |
| V3 timeouts | a hanging engine (sleep 600 vs 3 s budget) is killed and recorded as an honest `error` row; a crashing engine (exit 7) carries exit code + stderr; a healthy engine still reports `ok`; a REAL engine with an impossible 1 s budget is killed live |
| V4 missing engines | partial install (5/12 binaries) + the canonical zero-engine state + the allowlist state — scans complete, ledger shows `not_checked`, gates stay truthful |
| V5 heavy apps | the two heaviest corpus apps (110/104 MB) scanned with bounded engine budgets; failures land per-app/per-engine; a control app and the batch CSV stay intact |
| V6 EPSS | score-date freshness on the production cache; missing-file / corrupt-gz / truncated-feed imports all degrade to structured errors (never a traceback — 0.3.1 fixed a live-killed-every-scan bug here); valid imports round-trip |
| V7 CI on the commit | `git status` clean at HEAD + full pytest + ruff + `scripts/ci_dod.py` |

The exit code is 0 only when every check passed. `scan`/`batch` grew
`--engine-timeout` in 0.3.1 so operators can bound heavy apps per call.

## Licence

MIT (see `LICENSE`). Engine licences are declared per adapter and reported by
`heisenberg doctor`; GPL/AGPL engines run as subprocesses only — enforced by
`tests/test_licences.py`. MASVS control titles © OWASP MASVS project (used
for compliance mapping, verbatim from the official repo).
