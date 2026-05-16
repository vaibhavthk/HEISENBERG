"""Grype adapter - CVE + EPSS/KEV matching (Apache-2.0). Subprocess only.

``grype <apk> -o json`` prints the vulnerability match report on stdout.
core/engine_findings.py converts matches into findings whose severity
comes from grype's own rating - but their tier contribution is capped at
1: a CVE match is supply-chain risk, never "demonstrated behaviour".
"""

from __future__ import annotations

from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.models.options import ScanOptions


class GrypeEngine(Engine):
    name = "grype"
    capability = "cve.scan"
    licence = "Apache-2.0"
    binary = "grype"
    version_flag = ("--version",)

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        argv = ("grype", str(target), "-o", "json")
        return self._invoke(argv, options.engine_timeout_s, artifact=out / "stdout.raw.txt")
