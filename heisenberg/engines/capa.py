"""capa adapter - native .so capability analysis (Apache-2.0). Subprocess only.

``capa -j [-r RULES] <so>`` prints the capability report as JSON on stdout.
The adapter runs capa once per native library (capa analyses one file per
invocation) and concatenates each JSON document into
``engines/capa/stdout.raw.txt`` separated by a ``### <lib>`` marker line,
so a single evidence artifact cites all of them. MITRE ATT&CK mapping and
MASVS tagging happen in core/engine_findings.py.

Rules discovery (VERIFIED against capa 10.0.0): the standalone capa
release embeds its rules, but the ``pip install flare-capa`` build does
NOT - it errors with "default embedded rules not found" unless ``-r``
points at a checkout of github.com/mandiant/capa-rules (Apache-2.0). The
adapter therefore looks for a rules directory in a small, ordered list
(environment first, then conventional locations) and adds ``-r`` when it
finds one; without one it still invokes capa so a rules-embedding binary
works unmodified.
"""

from __future__ import annotations

import os
import zipfile
from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult, time_ms
from heisenberg.models.options import ScanOptions


def _rules_dir() -> Path | None:
    """First existing capa-rules directory, or None.

    Order: $HEISENBERG_CAPA_RULES, $CAPA_RULES, ~/.capa-rules,
    ~/.local/share/capa-rules, ~/.config/capa/rules.
    """
    candidates = (
        os.environ.get("HEISENBERG_CAPA_RULES"),
        os.environ.get("CAPA_RULES"),
        str(Path.home() / ".capa-rules"),
        str(Path.home() / ".local/share/capa-rules"),
        str(Path.home() / ".config/capa/rules"),
    )
    for raw in candidates:
        if raw and _looks_like_rules(Path(raw)):
            return Path(raw)
    return None


def _looks_like_rules(root: Path) -> bool:
    """True when the directory tree contains capa rule YAML anywhere.

    The capa-rules checkout keeps its rules in nested category directories
    (anti-analysis/, collection/, ...), NOT at the repo root - a root-level
    ``*.yml`` glob finds nothing there (live-fire lesson).
    """
    try:
        return root.is_dir() and any(root.rglob("*.yml"))
    except OSError:
        return False


class CapaEngine(Engine):
    name = "capa"
    capability = "native.capabilities"
    licence = "Apache-2.0"
    binary = "capa"
    version_flag = ("--version",)

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        libs = self._native_libs(target, out)
        if not libs:
            return EngineResult(
                tool=self.name, version=self.version(),
                argv=("capa", "-j", "<no-native-libs>"),
                exit_code=None, duration_ms=0,
                stdout_excerpt="", stderr_excerpt="no native libraries (.so) to analyse",
                status="skipped",
            )

        started = time_ms()
        rules = _rules_dir()
        rule_args: tuple[str, ...] = ("-r", str(rules)) if rules is not None else ()
        argv: tuple[str, ...] = ("capa", "-j", "<native-libs>")
        exit_codes: list[int | None] = []
        documents: list[str] = []
        failures: list[str] = []
        for lib in libs:
            argv = ("capa", "-j", *rule_args, str(lib))
            result = self._invoke(
                argv, options.engine_timeout_s,
                artifact=out / f"stdout.raw.{lib.name}.txt",
            )
            exit_codes.append(result.exit_code)
            if result.exit_code != 0 and result.stderr_excerpt:
                failures.append(result.stderr_excerpt.splitlines()[0][:200])
            lib_artifact = out / f"stdout.raw.{lib.name}.txt"
            if result.exit_code == 0 and lib_artifact.is_file():
                documents.append(f"### {lib.name}")
                documents.append(lib_artifact.read_text(encoding="utf-8", errors="replace"))
        joined = "\n".join(documents)
        if joined:
            self.write_text(out / "stdout.raw.txt", joined)
        ok = any(code == 0 for code in exit_codes)
        if not ok:
            hint = ""
            if rules is None:
                hint = (
                    " | hint: no capa rules directory found - pip installs of flare-capa "
                    "do not embed rules; check out github.com/mandiant/capa-rules and "
                    "set HEISENBERG_CAPA_RULES"
                )
            first = failures[0] if failures else ""
            return EngineResult(
                tool=self.name, version=self.version(), argv=argv,
                exit_code=exit_codes[-1], duration_ms=time_ms() - started,
                stdout_excerpt=joined[:4096],
                stderr_excerpt=("capa failed on every native library: " + first + hint).strip(),
                status="error",
            )
        return EngineResult(
            tool=self.name, version=self.version(), argv=argv,
            exit_code=0, duration_ms=time_ms() - started,
            stdout_excerpt=joined[:4096],
            stderr_excerpt="" if not failures else f"{len(failures)} lib(s) failed",
            status="ok",
        )

    def _native_libs(self, target: Path, out: Path) -> list[Path]:
        """Materialise every lib/*.so member for per-file invocation."""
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
