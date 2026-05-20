"""Quark adapter - behavioural rule analysis (GPL-3.0). Subprocess only.

``quark -a <apk> -o <out.json>`` writes the rule-by-rule JSON report
(confidence per behaviour rule, weights, total score) to a file. The raw
JSON is preserved as the evidence artifact; core/engine_findings.py turns
high-confidence behavioural matches into findings with tier contribution
capped at 2 (behaviour-rule correlation is API co-occurrence, not a
verified dataflow - the tier ladder only reaches 3 through verified
source->sink evidence).
"""

from __future__ import annotations

from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.models.options import ScanOptions


class QuarkEngine(Engine):
    name = "quark"
    capability = "behaviour.rules"
    licence = "GPL-3.0"
    binary = "quark"
    version_flag = ("--version",)

    def version(self) -> str | None:
        import re
        import subprocess

        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                ["quark", "--version"], capture_output=True, text=True, timeout=15, check=False
            )
        except (OSError, subprocess.SubprocessError):
            return None
        # VERIFIED against quark 26.12.1: an ASCII banner precedes the
        # single line "quark, version X.Y.Z" - take THAT line, not line 1.
        match = re.search(
            r"quark,\s*version\s+(\S+)", proc.stdout or proc.stderr or ""
        )
        return match.group(1) if match else None

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        report = out / "report.json"
        argv = ("quark", "-a", str(target), "-o", str(report))
        result = self._invoke(argv, options.engine_timeout_s)
        if report.is_file():
            # The harvest reads engines/<tool>/stdout.raw.txt: mirror the
            # report there so the facade sees quark's findings uniformly.
            self.write_text(
                out / "stdout.raw.txt", report.read_text(encoding="utf-8", errors="replace")
            )
            # quark writes its report even when it exits non-zero on warnings
            if result.status != "ok":
                import dataclasses

                result = dataclasses.replace(
                    result,
                    stderr_excerpt=(result.stderr_excerpt + " | partial: report written").strip(" |"),
                    status="ok",
                )
        return result
