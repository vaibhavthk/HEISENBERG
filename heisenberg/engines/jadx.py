"""JADX adapter - DEX -> Java decompiler (Apache-2.0). Subprocess only.

Implements the APKHunt decompile-retry idea (ideas only, no GPL code):
``auto -> simple -> per-DEX``. jadx's own ``auto`` mode falls back per
method; when the whole translation still fails we retry with
``--decompilation-mode simple`` (fewer transforms), and for multi-DEX
packages we finally split the archive and decompile every ``classes*.dex``
on its own. Every attempt is recorded in ``engines/jadx/attempts.txt`` so
the run manifest stays honest about what was tried and what it produced.
"""

from __future__ import annotations

import dataclasses
import zipfile
from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.models.options import ScanOptions

_SOURCES = "sources"  # jadx writes .java under <outdir>/sources


class JadxEngine(Engine):
    name = "jadx"
    capability = "java.decompile"
    licence = "Apache-2.0"
    binary = "jadx"
    version_flag = ("--version",)

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        timeout = options.engine_timeout_s
        attempts: list[str] = []
        result = self._try(
            ("jadx", "--decompilation-mode", "auto", "--no-res", "-d", str(out), str(target)),
            timeout, attempts, "auto",
        )
        final = self._finalise(result, out, attempts, target)
        if final is not None:
            return final

        # 2. simple mode: plain translation, no imports/inference.
        result = self._try(
            ("jadx", "--decompilation-mode", "simple", "--no-res", "-d", str(out), str(target)),
            timeout, attempts, "simple",
        )
        final = self._finalise(result, out, attempts, target)
        if final is not None:
            return final

        # 3. per-DEX: split multi-dex archives and decompile each alone.
        dex_dir = out / "dex"
        extracted = self._extract_dexes(target, dex_dir)
        for dex in extracted:
            result = self._try(
                (
                    "jadx", "--decompilation-mode", "simple", "--no-res",
                    "-d", str(out), str(dex),
                ),
                timeout, attempts, dex.name,
            )
        final = self._finalise(result, out, attempts, target)
        if final is not None:
            return final

        # Every attempt failed or produced no sources.
        from heisenberg.engines.base import time_ms

        return EngineResult(
            tool=self.name,
            version=self.version(),
            argv=("jadx", str(target)),
            exit_code=result.exit_code if result else None,
            duration_ms=result.duration_ms if result else time_ms(),
            stdout_excerpt=(result.stdout_excerpt if result else ""),
            stderr_excerpt=(
                (result.stderr_excerpt if result else "") + " | no java sources produced"
            ).strip(" |"),
            status="error",
        )

    # -- helpers --------------------------------------------------------------
    def _finalise(
        self,
        result: EngineResult | None,
        out: Path,
        attempts: list[str],
        target: Path,
    ) -> EngineResult | None:
        """Write the attempts log; return the result when sources exist.

        Partial output (jadx exited non-zero but .java files exist) is an
        ACCEPTED ``ok`` result: the capability delivered, and attempts.txt
        records the imperfect exit code for the run manifest.
        """
        self.write_text(out / "attempts.txt", "\n".join(attempts) + "\n")
        if result is None:
            return None
        if self._java_files(out) == 0:
            return None
        if result.status != "ok":
            result = dataclasses.replace(
                result,
                stderr_excerpt=(result.stderr_excerpt + " | partial: sources produced").strip(" |"),
                status="ok",
            )
        return result

    def _try(
        self,
        argv: tuple[str, ...],
        timeout: int,
        attempts: list[str],
        label: str,
    ) -> EngineResult:
        result = self._invoke(argv, timeout)
        out_dir = Path(argv[argv.index("-d") + 1]) if "-d" in argv else Path()
        attempts.append(
            f"{label}: exit={result.exit_code} java_files={self._java_files(out_dir)} "
            f"argv={' '.join(argv)} duration_ms={result.duration_ms}"
        )
        return result

    def _java_files(self, out: Path) -> int:
        sources = Path(out) / _SOURCES
        if not sources.is_dir():
            return 0
        return sum(1 for _ in sources.rglob("*.java"))

    def _extract_dexes(self, target: Path, dex_dir: Path) -> list[Path]:
        """Pull every classes*.dex member out so jadx gets one DEX at a time."""
        try:
            dex_dir.mkdir(parents=True, exist_ok=True)
            out: list[Path] = []
            with zipfile.ZipFile(target) as archive:
                names = [
                    n for n in archive.namelist()
                    if n.startswith("classes") and n.endswith(".dex")
                ]
                for name in sorted(names):
                    dest = dex_dir / Path(name).name
                    dest.write_bytes(archive.read(name))
                    out.append(dest)
            return out
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
            return []


__all__ = ["JadxEngine"]
