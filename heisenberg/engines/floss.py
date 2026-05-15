"""FLOSS adapter - native obfuscated string recovery (Apache-2.0). Subprocess only.

``floss -j <so>`` prints recovered static/stack/decoded strings as JSON.
Like capa we run FLOSS once per native library and concatenate the JSON
documents into ``engines/floss/stdout.raw.txt`` with ``### <lib>`` marker
lines - a single evidence artifact for every recovered string.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult, time_ms
from heisenberg.models.options import ScanOptions


class FlossEngine(Engine):
    name = "floss"
    capability = "native.strings"
    licence = "Apache-2.0"
    binary = "floss"
    version_flag = ("--version",)

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        libs = self._native_libs(target, out)
        if not libs:
            return EngineResult(
                tool=self.name, version=self.version(),
                argv=("floss", "-j", "<no-native-libs>"),
                exit_code=None, duration_ms=0,
                stdout_excerpt="", stderr_excerpt="no native libraries (.so) to analyse",
                status="skipped",
            )

        started = time_ms()
        argv: tuple[str, ...] = ("floss", "-j", "<native-libs>")
        exit_codes: list[int | None] = []
        documents: list[str] = []
        for lib in libs:
            argv = ("floss", "-j", str(lib))
            result = self._invoke(
                argv, options.engine_timeout_s,
                artifact=out / f"stdout.raw.{lib.name}.txt",
            )
            exit_codes.append(result.exit_code)
            lib_artifact = out / f"stdout.raw.{lib.name}.txt"
            if lib_artifact.is_file():
                documents.append(f"### {lib.name}")
                documents.append(lib_artifact.read_text(encoding="utf-8", errors="replace"))
        joined = "\n".join(documents)
        if joined:
            self.write_text(out / "stdout.raw.txt", joined)
        ok = any(code == 0 for code in exit_codes)
        if not ok:
            return EngineResult(
                tool=self.name, version=self.version(), argv=argv,
                exit_code=exit_codes[-1], duration_ms=time_ms() - started,
                stdout_excerpt=joined[:4096],
                stderr_excerpt="floss failed on every native library",
                status="error",
            )
        return EngineResult(
            tool=self.name, version=self.version(), argv=argv,
            exit_code=0, duration_ms=time_ms() - started,
            stdout_excerpt=joined[:4096], stderr_excerpt="",
            status="ok",
        )

    def _native_libs(self, target: Path, out: Path) -> list[Path]:
        lib_dir = out / "libs"
        try:
            materialised: list[Path] = []
            with zipfile.ZipFile(target) as archive:
                names = [n for n in archive.namelist() if n.startswith("lib/") and n.endswith(".so")]
                if not names:
                    return []
                lib_dir.mkdir(parents=True, exist_ok=True)
                for name in sorted(names):
                    dest = lib_dir / Path(name).name
                    dest.write_bytes(archive.read(name))
                    materialised.append(dest)
            return materialised
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
            return []
