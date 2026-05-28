"""SootUp adapter - interprocedural source->sink taint dataflow (LGPL-2.1). Subprocess only.

SootUp (https://github.com/soot-oss/SootUp, LGPL-2.1) is never imported: the
runner jar shipped in ``engines/sootup/`` is executed as

    java -cp "<home>/lib/*" heisenberg.sootup.TaintRunner --apk <apk> ...

which answers a stable JSON contract (stdout): source sites, IFDS-heros
solver facts and every verified source->sink path. The harvest layer
``from_sootup`` turns those paths into the ONLY engine findings allowed to
carry ``tier_contribution=3`` - a demonstrated dataflow, re-verified on disk
like every other finding. LGPL isolation is the same subprocess contract as
semgrep; the Java sources live in the repo, they are not vendored GPL.

Install (see ``scripts/install-sootup.sh``): JDK 21, Maven, then the script
builds ``engines/sootup`` into ``~/.heisenberg/engines/sootup`` (or
``HEISENBERG_SOOTUP_HOME``).
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.models.options import ScanOptions


def sootup_home_default() -> Path:
    """Where the SootUp engine install lives (env-overridable)."""
    env = os.environ.get("HEISENBERG_SOOTUP_HOME", "")
    if env:
        return Path(env)
    return Path.home() / ".heisenberg" / "engines" / "sootup"


def _java_heap_default() -> str:
    """JVM heap cap; overridable via HEISENBERG_SOOTUP_XMX (e.g. '1500m')."""
    return os.environ.get("HEISENBERG_SOOTUP_XMX", "2000m")


class SootUpEngine(Engine):
    name = "sootup"
    capability = "taint.dataflow"
    licence = "LGPL-2.1"
    binary = "java"
    version_flag = ("--version",)

    # -- install discovery ---------------------------------------------------

    def runner_jar(self) -> Path | None:
        home = sootup_home_default()
        jar = home / "lib" / "sootup-taint-runner.jar"
        return jar if jar.is_file() else None

    def available(self) -> bool:
        from heisenberg.engines.base import _engines_hidden

        if _engines_hidden(self.name):
            return False
        if shutil.which(self.binary) is None:
            return False
        return self.runner_jar() is not None

    def version(self) -> str | None:
        """SootUp analysis version (the runner reports its contract + libs)."""
        home = sootup_home_default()
        version_file = home / "sootup.version"
        if version_file.is_file():
            try:
                return f"sootup {version_file.read_text(encoding='utf-8').strip()}"
            except OSError:
                return None
        return None

    # -- the subprocess contract ---------------------------------------------

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        jar = self.runner_jar()
        if jar is None:
            return EngineResult(
                tool=self.name,
                version=self.version(),
                argv=("java", "-cp", "<no-runner-jar>"),
                exit_code=None,
                duration_ms=0,
                stdout_excerpt="",
                stderr_excerpt="sootup runner jar missing: run scripts/install-sootup.sh",
                status="skipped",
            )

        home = jar.parent.parent
        platforms = home / "platforms"
        lib_dir = jar.parent
        timeout = max(60, options.engine_timeout_s)
        # watchdog fires before the adapter timeout so a runaway solver exits
        # with ITS exit code (3) instead of an opaque subprocess kill.
        watchdog = max(60, timeout - 30)
        argv = (
            "java",
            f"-Xmx{_java_heap_default()}",
            "-Dslf4j.simpleLogger.defaultLogLevel=error",
            "-cp",
            f"{lib_dir}/*",
            "heisenberg.sootup.TaintRunner",
            "--apk",
            str(target),
            "--platforms",
            str(platforms),
            "--watchdog",
            str(watchdog),
        )
        return self._invoke(argv, timeout, artifact=out / "stdout.raw.txt")
