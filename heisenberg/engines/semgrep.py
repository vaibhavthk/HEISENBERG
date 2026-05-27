"""Semgrep adapter - taint rules on decompiled Java/Kotlin (LGPL-2.1). Subprocess only.

Runs the project's own rule pack (``data/semgrep/*.yaml`` - Apache-2.0
pattern rules with heisenberg metadata: tier_contribution, masvs, m1_m10)
over the jadx decompiled sources when those exist. Without decompiled
sources the adapter reports ``skipped`` - a missing prerequisite is not an
engine error, and never a fake success either.
"""

from __future__ import annotations

from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.models.options import ScanOptions


def semgrep_rules_dir_default() -> Path:
    """Shipped starter semgrep rule pack (data/semgrep next to the package)."""
    return Path(__file__).resolve().parent.parent / "data" / "semgrep"


class SemgrepEngine(Engine):
    name = "semgrep"
    capability = "taint.rules"
    licence = "LGPL-2.1"
    binary = "semgrep"
    version_flag = ("--version",)

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        sources = workdir / "engines" / "jadx" / "sources"
        if not sources.is_dir() or not any(sources.rglob("*.java")):
            return EngineResult(
                tool=self.name, version=self.version(),
                argv=("semgrep", "--json", "<no-decompiled-sources>"),
                exit_code=None, duration_ms=0,
                stdout_excerpt="",
                stderr_excerpt="no decompiled sources to scan: run java.decompile (jadx) first",
                status="skipped",
            )

        rules_dir = semgrep_rules_dir_default()
        if not rules_dir.is_dir() or not any(rules_dir.glob("*.yaml")):
            return EngineResult(
                tool=self.name, version=self.version(),
                argv=("semgrep", "--json", "<no-rules>"),
                exit_code=None, duration_ms=0,
                stdout_excerpt="",
                stderr_excerpt=f"no semgrep rules found under {rules_dir}",
                status="skipped",
            )

        argv = (
            "semgrep", "--json", "--config", str(rules_dir),
            "--timeout", str(options.engine_timeout_s), str(sources),
        )
        return self._invoke(argv, options.engine_timeout_s, artifact=out / "stdout.raw.txt")
