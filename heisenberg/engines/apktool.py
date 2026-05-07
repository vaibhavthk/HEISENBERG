"""Apktool adapter - smali + resource extraction (Apache-2.0). Subprocess only.

``apktool d -f -o <dir> <apk>`` materialises smali for every DEX plus the
decoded resources (manifest included). The output tree is the fallback
surface for smali.extract when jadx is absent, and the input surface for
smali-based rules. The adapter records the invocation; the smali tree stays
in ``engines/apktool/out/`` as the evidence artifact.
"""

from __future__ import annotations

from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.models.options import ScanOptions


class ApktoolEngine(Engine):
    name = "apktool"
    capability = "smali.extract"
    licence = "Apache-2.0"
    binary = "apktool"
    version_flag = ("--version",)

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir) / "out"
        argv = ("apktool", "d", "--force", "-o", str(out), str(target))
        result = self._invoke(argv, options.engine_timeout_s)
        # A produced smali tree makes even a non-zero exit a delivered capability.
        if out.is_dir() and any(out.rglob("*.smali")):
            if result.status != "ok":
                import dataclasses

                result = dataclasses.replace(
                    result,
                    stderr_excerpt=(result.stderr_excerpt + " | partial: smali produced").strip(" |"),
                    status="ok",
                )
        return result
