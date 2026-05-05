"""APKiD adapter - packer / obfuscator / compiler identification (GPL-3.0).

GPL engine: ALWAYS invoked as a subprocess; never imported in-process
(enforced by tests/test_licences.py). Run FIRST in the pipeline (triage).

CLI contract (verified against the apkid CLI): ``apkid --json <apk>``
prints a JSON report on stdout. We store the raw stdout verbatim as the
evidence artifact ``engines/apkid/stdout.raw.txt``; parsing into findings
happens in core/engine_findings.py (pure core, single hash implementation).
"""

from __future__ import annotations

from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.models.options import ScanOptions


class ApkidEngine(Engine):
    name = "apkid"
    capability = "packer.identify"
    licence = "GPL-3.0"  # dual-licensed (commercial | GPL-3.0); we run the CLI only
    binary = "apkid"
    # VERIFIED against apkid 3.2.0: there is no --version flag; the banner
    # line of ``apkid -h`` carries the version ("APKiD ... v3.2.0").
    version_flag = ("-h",)

    def version(self) -> str | None:
        import re
        import subprocess

        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                ["apkid", "-h"], capture_output=True, text=True, timeout=15, check=False
            )
        except (OSError, subprocess.SubprocessError):
            return None
        text = proc.stdout or proc.stderr or ""
        match = re.search(r"v(\d+\.\d+\.\d+)", text)
        return match.group(1) if match else None

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        argv = ("apkid", "--json", str(target))
        # Complete stdout -> the artifact findings cite (not the 4 KiB excerpt).
        return self._invoke(argv, options.engine_timeout_s, artifact=out / "stdout.raw.txt")
