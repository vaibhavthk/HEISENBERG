# Measured data (0.3.0)

Production measurements from the 0.3.0 release runs — reproducible with the
same commands on the same corpus manifest.

- `base-rates-legit-2026-12.csv` — per-rule measured false-positive rates:
  19 rules over the 130-app legitimate F-Droid corpus (in-process scope,
  `heisenberg measure run corpus/ --label legit-2026-12 --no-engines`) plus
  the SootUp taint-path rules measured on the engine-scoped sample
  (`--capabilities taint.dataflow --merge`, 44-app wide pass; one rule
  retains its 16-app first-pass measurement, labeled per corpus).
  `measure export --format csv` produces this file; the rates ride on
  every finding (`--show-base-rates`).
- `corpus-manifest-legit-2026-12.csv` — the corpus itself: 130 legitimate
  F-Droid apps with size + sha256 (deterministic namespace-spread selection,
  verified downloads). Use it to rebuild or extend the corpus.

Every rate is honest per its own corpus label; a rule that fires on
legitimate apps can never raise the Evidence Tier (the Tier Law).
