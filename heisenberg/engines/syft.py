"""Syft adapter - SBOM generation (Apache-2.0). Subprocess only.

``syft scan <apk> -o cyclonedx-json`` prints a CycloneDX SBOM on stdout.
The raw JSON is the evidence artifact; core/engine_findings.py merges the
library components into the SDK inventory and the SBOM seed.
"""

from __future__ import annotations

from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.models.options import ScanOptions


class SyftEngine(Engine):
    name = "syft"
    capability = "sbom.generate"
    licence = "Apache-2.0"
    binary = "syft"
    version_flag = ("--version",)

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        argv = ("syft", "scan", str(target), "-o", "cyclonedx-json")
        return self._invoke(argv, options.engine_timeout_s, artifact=out / "stdout.raw.txt")
