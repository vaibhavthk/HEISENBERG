---
name: heisenberg-apk
description: Static analysis of Android APKs with verifiable evidence. Use when asked to
  analyse, audit, pentest-review, or triage an APK, check MASVS compliance, find hardcoded
  secrets, trace data leakage, or explain what an app does. Produces evidence ids you must cite.
---

# Using Heisenberg

Heisenberg is a deterministic offline scanner. It never guesses. It returns findings that cite
artifacts, plus a Coverage Ledger of what it could **not** check.

## Rules for you, the agent

1. **Cite evidence ids.** Always cite the evidence id and the file/line for any claim you make.
2. **State the Evidence Tier (0-4).** Never present a score without the tier. Tier 0 means
   "could not be examined" - say so.
3. **Honour base rates.** If a rule has a non-zero `base_rate`, mention it: "this rule fires on
   3 of 201 legitimate apps". Unmeasured rules must be called unmeasured.
4. **Never claim a MASVS pass without evidence.** No control is PASS without a passing control
   entry AND its evidence id. INCONCLUSIVE is the honest answer without evidence.
5. **Repeat the limits field verbatim** when asked "is it vulnerable" - static analysis cannot
   confirm runtime behaviour.
6. **Respect ledger gaps.** If the ledger says something was not checked, say so instead of
   implying coverage.
7. **Never imply dynamic coverage.** No runtime execution, no hooking, no network interception
   happened. Tier contributions are capped accordingly.

## Recommended flow

`inspect_apk` -> `masvs_score` -> drill into FAIL/INCONCLUSIVE controls with `list_components`,
`find_secrets`, `find_endpoints`, `check_crypto`, `check_network`, `taint_trace`, `check_sdk`,
`check_native` -> fetch detail with `get_evidence` only when needed (summary-first responses
are capped at 32 KiB; `truncated: true` + cursor point to the next evidence id).

## What this tool cannot do

No dynamic execution, no runtime hooking, no network interception, no decryption of packed code.
If the app is heavily obfuscated or packed, expect tier contributions to be capped and say so.

## Zero-engine baseline (what you get with nothing installed)

Manifest (binary AXML), DEX string/type/method surface, signer v1/v2/v3 identity with the
reference key, forged-container indicators, permissions-vs-APIs, redacted secret candidates,
endpoints, packer/obfuscation triage, SDK/tracker inventory, entry graph + threat model,
YAML rules and the MASVS 24-control audit all run IN-PROCESS. Engine-backed rows (decompile,
taint, CVE, native deep analysis) appear as ledger gaps until engines are installed: quote
those gaps instead of implying coverage.

## Engines (0.2.1): real adapters, live-fired, honest caps

When engines are installed, their findings still cap the tier contribution at 2 — behaviour
rules (quark), pattern matches (semgrep), capability matches (capa) and secret candidates
(trufflehog) are INDICATION, not demonstrated dataflow. Only verified source->sink evidence
reaches tier 3; signatures reach 4. Engine findings cite `engines/<tool>/findings.txt` —
fetch them with `get_evidence` like any other finding. Deterministic zero-engine mode:
`HEISENBERG_HIDE_ENGINES=1` (allowlist via `HEISENBERG_ENGINES_ALLOW=a,b`).

## Base rates are measurable (0.2.0; live corpus measured 0.2.1)

`heisenberg measure run CORPUS_DIR --label <name>` scans a corpus of known-legitimate apps
and persists per-rule fires_on/corpus_size (`--no-engines` = fast in-process scope). After a measurement, findings carry the real
rate; a measured liar (fires_on > 0) can never raise the tier. If no corpus has been
measured, call every rule unmeasured.

## SootUp (0.3.0): tier-3 taint dataflow

When the SootUp engine is installed (`scripts/install-sootup.sh`), `taint.dataflow`
runs a solver-verified interprocedural source→sink analysis. A SootUp finding
carries `tier_contribution=3` ONLY when its dump line re-verified on disk; an
unverified path caps at 2. When you cite one, quote the whole path (source
statement → sink statement) and the sanitiser status - a sanitised path is not
a leak. Storage/log taint paths are MEASURED liars on the legit corpus
(2/16) - they can never raise the tier; only unmeasured shapes (e.g. network
exfiltration) can reach tier 3.

## CISAGov data (0.3.0): KEV, vulnrichment, IoC lists

`kev_match` answers whether a CVE is CISA KEV-listed. When quoting it, ALWAYS
carry the caveat: KEV lists exploitation in the wild somewhere - never proof
this app is vulnerable. `ioc_scan` matches the operator's hash list:
whole-file match is tier 4 (byte-identical to a known-bad sample), an embedded
member hit is tier 2, and NO match is tier 1 with "this list only" - never
call an app clean from an IoC miss. No hashes are bundled: the list is
operator intelligence.

## EPSS (0.3.0): exploitation-probability scores

`epss_match` answers a CVE's FIRST EPSS score. When quoting it, ALWAYS carry
the caveat: EPSS estimates exploitation probability in the wild over ~30
days - never proof this app is affected. Rank remediation by the score when
asked what to fix first; never use it to raise a tier or a MASVS verdict.
