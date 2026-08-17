# HEISENBERG SootUp engine — the tier-3 taint runner

Interprocedural **source→sink taint dataflow** over an APK's own DEX via
[SootUp 4.0.0](https://github.com/soot-oss/SootUp) (LGPL-2.1, subprocess
only — the same isolation class as semgrep; never imported as a library).

```
java -cp <install>/lib/* heisenberg.sootup.TaintRunner \
     --apk app.apk --platforms <install>/platforms [--android-jar] \
     [--watchdog <s>] [--max-findings <n>]
```

stdout is the stable JSON contract: source sites, stats and every
**solver-verified** source→sink path (source stmt, sink stmt, containing
methods, method-level path). `heisenberg/core/engine_findings.py::from_sootup`
turns each path into the ONE engine finding allowed
`tier_contribution=3` — and only when its dump line re-verifies on disk.

## Layout

- `src/main/java/heisenberg/sootup/TaintRunner.java` — view construction
  (DEX + optional android.jar), pre-scan for source sites, CHA call graph
  seeded from source-containing methods, JSON emission;
- `TaintProblem.java` — the heros IFDS taint problem: taint born at
  `x = source()`, flows through locals / library call results /
  constructor receivers, into callee parameters and back via returns;
  **sanitiser boundaries kill taint** (a hashed device id is not a leak);
- `SourceSinkTable.java` — the source/sink/sanitiser catalogue, mirroring
  `heisenberg/core/taint/sources.py` exactly (keep both in sync);
- `pom.xml` — Maven build (JDK 21).

## Install

```bash
scripts/install-sootup.sh          # → ~/.heisenberg/engines/sootup
# or: HEISENBERG_SOOTUP_HOME=/opt/heisenberg/sootup scripts/install-sootup.sh
```

The adapter (`heisenberg/engines/sootup_engine.py`) needs `java` on PATH
plus the install; `HEISENBERG_SOOTUP_XMX` overrides the JVM heap cap
(default 2000m).

## Precision, honestly stated

Facts are local variables — no heap/field/alias tracking; call graph is
CHA. That is the same precision class as the behaviour engines, but the
source→sink path itself is solver-verified. Measured limits:
- a 25 717-class / 129 550-method F-Droid client: ~62 s, bounded heap;
- naive full-graph propagation OOMs at 2.4 GB — the shipped scoping
  (taint-relevant paths only) is what makes real apps tractable;
- the android.jar is opt-in: source/sink detection is signature-based.
