# HEISENBERG reference catalogue

Every project listed here is a **source of ideas only**. Nothing is vendored.
GPL-licensed projects (APKHunt, semgrep rules of mobsfscan lineage, Quark
rules, etc.) are used ONLY through their ideas and, where engine-backed,
through subprocess invocation — never imported in-process (enforced by
`tests/test_licences.py`).

## Ideas actually shipped in the in-process core

| Reference (licence) | Ideas we used | Where it lives |
|---|---|---|
| APKHunt (GPL-3.0) | coverage ledger, entry graph, threat model, per-DEX retry *idea* | `core/ledger.py`, `core/threat.py`, engines/jadx.py retry chain |
| apkAnalyzer (MIT) | exit codes 0/1/2, INCONCLUSIVE, permissions-vs-APIs | `cli/` gate, `core/privacy.py` |
| HexForge (MIT) | evidence verifier, capability contracts, redaction by design | `core/evidence.py`, `engines/registry.py`, `core/secrets.py` |
| REA (MIT) | MCP tools, evidence paging with `parent_evidence_id` | `mcp/server.py`, `mcp/paging.py` |
| NetForensiq (MIT) | evidence tiers, measured base rates, reference-key identity, forged-header indicators | `core/tier.py`, `models/finding.py`, `core/identity.py`, `core/integrity.py` |
| OWASP MASVS v2.1 / MASTG | 24-control audit, MASWE mapping | `core/masvs.py`, `heisenberg/data/rules/` |
| OWASP Mobile Top 10 2024 | M1-M10 tags on findings | `models/finding.py` |
| apkleaks (MIT) | endpoint/URI triage from the string pool | `core/endpoints.py` |
| APKiD (Apache-2.0) | packer triage runs FIRST | `core/triage.py`, engines/apkid.py |
| Exodus trackers (CC) | tracker SDK fingerprints | `core/privacy.py` |
| aapt / Android chunk format | binary AXML string-pool + chunk parsing | `core/axml.py` |
| Dalvik DEX spec | string/type/method-id tables | `core/dex.py` |
| APK Signing Block spec (source.android.com) | v2=0x7109871a, v3=0xf05368c0, magic "APK Sig Block 42" | `core/identity.py` |

## Engine integration plan (subprocess adapters behind capability contracts)

| Engine (licence) | capability | adapter | state |
|---|---|---|---|
| Androguard (Apache-2.0) | manifest/DEX deep parse | `engines/androguard_engine.py` | the single documented library exception; real, live-fired 4.1.4 |
| JADX (Apache-2.0) | `java.decompile` (retry auto→simple→per-DEX) | `engines/jadx.py` | real, live-fired 1.5.1 |
| Apktool (Apache-2.0) | `smali.extract` | `engines/apktool.py` | real, live-fired 2.11.1 |
| APKiD (GPL-3.0; subprocess only) | `packer.identify` | `engines/apkid.py` | real, live-fired 3.2.0 |
| Semgrep (LGPL-2.1; CLI use) | `rules.run` on decompiled code | `engines/semgrep.py` | real, live-fired 1.190.0 |
| Quark (GPL-3.0; subprocess only) | `behaviour.rules` | `engines/quark.py` | real, live-fired 26.12.1 |
| TruffleHog (AGPL-3.0; subprocess only) | `secrets.detect` verification | `engines/trufflehog.py` | real, live-fired 3.101.0 |
| Syft (Apache-2.0) / Grype | `sbom.generate` / `cve.scan` | `engines/syft.py`, `engines/grype.py` | real, live-fired 1.58.0 / 0.124.0 |
| capa (Apache-2.0) / FLOSS (Apache-2.0) | native capabilities / strings | `engines/capa.py`, `engines/floss.py` | real, live-fired 10.0.0 / 3.2.0 |
| SootUp (MIT) | CFG + points-to for real taint | future engine | not yet wired |

`heisenberg doctor` reports each engine's presence, version and licence;
missing engines degrade to ledger rows, never crashes.


## Shipped adapter contracts (0.2.0 — REAL wiring, verified flags)

| Engine | Adapter invocation (verified against each tool's CLI) | Findings produced |
|---|---|---|
| jadx | `jadx --decompilation-mode auto --no-res -d <out> <apk>`, retry chain auto → simple → per-DEX (`engines/jadx/attempts.txt` records every attempt) | none directly — decompiled sources feed semgrep |
| apktool | `apktool d --force -o <out> <apk>` | smali tree (capability surface) |
| androguard | library engine (Apache-2.0 exception): refined manifest/DEX dump to `engines/androguard/surface.txt` | none (cross-check surface) |
| apkid | `apkid --json <apk>` | packer / anti-VM / anti-debug findings (tier 2 cap) |
| semgrep | `semgrep --json --config data/semgrep <jadx sources>` | taint-rule findings from our Apache-2.0 rule pack |
| quark | `quark -a <apk> -o <report.json>` | behaviour-rule findings (confidence-capped at tier 2) |
| trufflehog | `trufflehog filesystem <apk> --json --no-verification` | secret candidates (masked; exit 183 = completed run) |
| syft | `syft scan <apk> -o cyclonedx-json` | SBOM inventory dump |
| grype | `grype <apk> -o json` | CVE findings (tier 1 — supply-chain risk) |
| capa | `capa -j [-r RULES] <so>` per native lib (rules discovery: `$HEISENBERG_CAPA_RULES`, `$CAPA_RULES`, `~/.capa-rules`, `~/.local/share/capa-rules`, `~/.config/capa/rules`; pip installs do NOT embed rules) | native capability findings |
| floss | `floss -j <so>` per native lib | recovered secret-shaped strings (masked) |

All artifacts live under `engines/<tool>/` in the scan workspace; findings
cite the masked `engines/<tool>/findings.txt` line that the evidence
verifier re-hashes. `ok | skipped | error` statuses flow to the ledger
and the CI gate.

## Live-fire validation (0.2.1 — real engines on a real app)

All 11 engines installed on one workstation (jadx 1.5.1, apktool 2.11.1,
androguard 4.1.4, apkid 3.2.0, semgrep 1.190.0, quark 26.12.1,
trufflehog 3.101.0, syft 1.58.0, grype 0.124.0, capa 10.0.0, floss 3.2.0)
and fired against a production F-Droid client APK: **10/10 engine
capabilities `ok`**, every engine finding verified against its workspace
artifact. Contracts the live run corrected:

- apkid has NO `--version` flag (usage error) — version parsed from the
  `-h` banner;
- quark prints an ASCII banner before the real "quark, version X" line;
- quark needs its rules checkout (`~/.quark-engine/quark-rules`) and its
  `--multi-process` mode crashes (upstream `IndexError`) — single-process
  takes ~147 s on a 9 MB DEX, hence the 300 s engine timeout;
- pip installs of flare-capa do NOT embed rules — `-r` discovery added;
- `HEISENBERG_HIDE_ENGINES` / `HEISENBERG_ENGINES_ALLOW` pin the
  zero-engine canonical state (tests, goldens, CI comparability) without
  uninstalling anything;
- the run manifest now carries redacted stdout/stderr excerpts per engine
  so "see run manifest" always leads somewhere.

## SootUp — the tier-3 engine (0.3.0)

`engines/sootup/` ships a JVM taint runner (built by
`scripts/install-sootup.sh` into `~/.heisenberg/engines/sootup/`):
SootUp 4.0.0 (LGPL-2.1) **subprocess-only** — same isolation class as
semgrep. `java -cp lib/* heisenberg.sootup.TaintRunner --apk <apk>` runs
an interprocedural IFDS source→sink taint analysis on the APK's own DEX:

- sources/sinks/sanitisers mirror `core/taint/sources.py` exactly;
- CHA call graph seeded from source-containing methods only;
- taint flows through locals (documented: no heap/field/alias tracking),
  through library call results, and through constructor receivers;
- sanitiser boundaries kill taint (a hashed device id is not a leak);
- the runner answers a stable JSON contract; `from_sootup` turns each
  verified path into the ONE engine finding allowed
  `tier_contribution=3` — and only when its dump line re-verifies on disk
  (an unverified path caps at 2 like any other claim).

Memory-bounded by design: the zero fact does NOT wander the reachable
graph (that materialises every CFG and explodes memory on real apps —
measured on a 25 717-class F-Droid client: OOM at 2.4 GB the naive way,
62 s / bounded heap scoped to taint-relevant paths the shipped way).
The android.jar is opt-in (`--android-jar`): source/sink detection is
signature-based, framework bodies are not needed.

## CISAGov public-data integrations (0.3.0)

The [CISAGov organisation review](https://github.com/cisagov) ranked its
496 public repos for this project. Three became integrations; the rest
were reviewed and deliberately not integrated (reasons below).

### Integrated

| resource | licence | integration |
|---|---|---|
| [kev-data](https://github.com/cisagov/kev-data) | public-domain data | `heisenberg kev update [--source cisa\|kev-data\|FILE]` — offline KEV snapshot (the kev-data mirror fetches where cisa.gov blocks offline networks). Scan-time: matching CVE findings are marked `[CISA KEV]`, severity escalated, MASVS-CODE-3 attached. **Never the tier** — enforced by test. |
| [vulnrichment](https://github.com/cisagov/vulnrichment) | CC0-1.0 | `heisenberg vulnrichment import <checkout>` — SSVC decisions, CVSS, CWE per CVE into the cache index; scan-time context on matching CVE findings (never tier evidence). |
| FIRST EPSS feed ([epss.cyentia.com](https://epss.cyentia.com/epss_scores-current.csv.gz), public data feed - verify terms at the source) | public data | `heisenberg epss update [--source feed\|FILE]` — offline EPSS snapshot (~430k rows, kept as-downloaded). Scan-time: matching CVE findings carry `EPSS <score> (percentile <p>)` in limits + remediation ranking. **Never the tier** — enforced by test. MCP `epss_match`. |
| [ioc-scanner](https://github.com/cisagov/ioc-scanner) | MIT | the dependency-free hash-scan idea, reimplemented: `heisenberg ioc scan <apk> --list iocs.txt` + MCP `ioc_scan` tool. Whole-file hash match → tier 4; embedded member match → tier 2; no match → tier 1 with the "this list only" caveat. **No bundled hashes** — the embedded blob in ioc-scanner is sample material, not an Android indicator set; operator intelligence only. |

The honesty rules from the review itself are enforced by tests:
KEV membership does not prove an app is vulnerable (tier contribution
stays 1); IoC "no match" is not "clean" (tier 1, list-scoped caveat).

### Reviewed, deliberately NOT integrated

| resource | reason |
|---|---|
| [Thorium](https://github.com/cisagov/thorium) | scalable file-analysis orchestration — heavyweight, Kubernetes-oriented, dynamic-analysis focus (conflicts with `no_dynamic`); kept as an architecture reference only (scan-job queueing, artifact indexing, evidence tagging ideas). |
| [Detection_Rules](https://github.com/cisagov/Detection_Rules) | Sigma rules are SIEM/log-oriented; referenced for rule metadata and test-case design only — not directly loadable by an Android static rule engine. |
| [Malcolm](https://github.com/cisagov/Malcolm) | PCAP/Zeek/Suricata network-artifact analysis — useful only if a network-traffic analysis capability is ever added; not static APK inspection. |
| [NAVV](https://github.com/cisagov/network-architecture-verification-and-validation) | same lane (PCAP→spreadsheets); also downloads geolocation databases by default — offline behaviour would need review first. |

### Data licensing notes

- KEV JSON: US government work — public domain (kev-data mirror carries
  the same content);
- vulnrichment records: CC0-1.0;
- ioc-scanner: MIT (code NOT copied; only the scanning idea is used —
  and its embedded hash blob is deliberately not imported).
