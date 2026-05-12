"""Engine adapters (engines/base.py) - the L0 contract.

Laws for this layer (enforced by tests/test_layers.py + tests/test_licences.py):

  * Engines are ALWAYS invoked as subprocesses (``subprocess.run`` with a
    timeout, captured stdout/stderr and a recorded argv). They are NEVER
    imported as Python libraries, with ONE documented exception: androguard
    (Apache-2.0) lives behind engines/androguard_engine.py only.
  * ``run()`` returns an EngineResult; adapters never raise bare exceptions
    to signal "missing tool" (that is EngineUnavailable from registry.py).
  * This layer knows nothing about core/, api/, cli/, mcp/ or report/.
"""

from __future__ import annotations

import dataclasses
import os
import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar

from heisenberg.models.options import ScanOptions


def _engines_hidden(name: str) -> bool:
    """True when deterministic mode hides this engine.

    ``HEISENBERG_HIDE_ENGINES`` (any value except empty/0/false) hides all
    engines; ``HEISENBERG_ENGINES_ALLOW`` names the exceptions.
    """
    raw = os.environ.get("HEISENBERG_HIDE_ENGINES", "")
    if raw.strip().lower() in ("", "0", "false", "no"):
        return False
    allowed = {
        part.strip()
        for part in os.environ.get("HEISENBERG_ENGINES_ALLOW", "").split(",")
        if part.strip()
    }
    return name not in allowed


@dataclasses.dataclass(frozen=True)
class EngineResult:
    """Structured record of one engine invocation.

    ``status`` is the adapter's own verdict about the run:

    * ``ok``      — the tool executed and its output artifact was written;
    * ``skipped`` — the tool is installed but its input contract is not met
      (e.g. semgrep without decompiled sources): NOT an engine error;
    * ``error``   — the tool ran and failed (non-zero exit, timeout, crash).
      A skipped run must never look like an error, and an errored run must
      never look like success (CLI gate turns it into exit code 2).
    """

    tool: str
    version: str | None
    argv: tuple[str, ...]
    exit_code: int | None
    duration_ms: int
    stdout_excerpt: str
    stderr_excerpt: str
    status: str = "ok"


# How many bytes of captured output we keep in the run manifest.
_EXCERPT_BYTES = 4096


class Engine(ABC):
    """Base class for every engine adapter."""

    name: ClassVar[str]
    capability: ClassVar[str]  # primary capability served
    licence: ClassVar[str]  # SPDX-style licence string (doctor reports it)
    binary: ClassVar[str | None] = None  # CLI binary for subprocess engines
    version_flag: ClassVar[tuple[str, ...]] = ("--version",)
    # Only ever set on the documented androguard exception (library engine).
    library: ClassVar[str | None] = None

    def available(self) -> bool:
        """True when the engine can run right now.

        Deterministic mode: ``HEISENBERG_HIDE_ENGINES=1`` (any value other
        than empty/0/false) hides EVERY engine - the canonical zero-engine
        state, independent of what is installed (tests and golden capture
        pin it; CI can use it to compare in-process output across machines).
        ``HEISENBERG_ENGINES_ALLOW`` is a comma-separated engine-name
        allowlist that re-enables specific engines while hidden - the
        test harness uses it to opt fake engines in one by one.
        """
        if _engines_hidden(self.name):
            return False
        if self.binary is None and self.library is not None:
            import importlib.util

            try:
                return importlib.util.find_spec(self.library) is not None
            except (ImportError, ValueError):
                # a hostile meta_path finder is not our problem to solve
                return False
        if self.binary is not None:
            return shutil.which(self.binary) is not None
        return False

    def version(self) -> str | None:
        """Best-effort version string; None when unknown/unavailable."""
        if self.binary is None:
            # library engine (the documented androguard exception): the
            # installed distribution version is the truthful answer.
            if self.library is not None:
                try:
                    import importlib.metadata as _im

                    return _im.version(self.library)
                except (ImportError, ValueError):
                    return None
            return None
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                [self.binary, *self.version_flag],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        first = (proc.stdout or proc.stderr or "").strip().splitlines()
        return first[0].strip() if first else None

    @abstractmethod
    def run(
        self, target: Path, workdir: Path, options: ScanOptions
    ) -> EngineResult:
        """Execute the engine against ``target``, writing artifacts into ``workdir``.

        Contract (L0):
          * artifacts ALWAYS under ``workdir/engines/<name>/`` so the
            facade can materialise evidence against them;
          * raw captured stdout/stderr is preserved next to parsed output
            (``stdout.raw.txt``) - the artifact a finding cites;
          * returns an EngineResult with a truthful ``status`` field; the
            tool's own stdout/stderr is kept to the excerpts;
          * timeouts honour ``options.engine_timeout_s``;
          * NEVER raises for a tool-level failure - status carries it.
        """
        raise NotImplementedError

    # -- helpers shared by the real adapters ---------------------------------
    def artifact_dir(self, workdir: Path) -> Path:
        """Per-engine artifact directory inside the scan workspace."""
        out = workdir / "engines" / self.name
        out.mkdir(parents=True, exist_ok=True)
        return out

    def write_text(self, rel: Path, text: str) -> Path:
        """Write one artifact file (utf-8). Never raises on failure."""
        rel.parent.mkdir(parents=True, exist_ok=True)
        try:
            rel.write_text(text, encoding="utf-8")
        except OSError:
            pass
        return rel

    def _invoke(
        self,
        argv: tuple[str, ...],
        timeout_s: int,
        artifact: Path | None = None,
    ) -> EngineResult:
        """Run a fixed argv with timeout and capture; never uses a shell.

        When ``artifact`` is given, the COMPLETE stdout is written there
        (the run manifest keeps only the 4 KiB excerpt) - the artifact is
        what findings cite, so truncating it would truncate evidence.
        """
        started = time_ms()
        try:
            proc = subprocess.run(  # noqa: S603 - fixed argv, no shell
                list(argv),
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            exit_code: int | None = proc.returncode
            out, err = proc.stdout or "", proc.stderr or ""
        except subprocess.TimeoutExpired as exc:
            exit_code = None
            out, err = (exc.stdout or b"").decode("utf-8", "replace"), (
                exc.stderr or b""
            ).decode("utf-8", "replace")
        except OSError as exc:
            exit_code = None
            out, err = "", str(exc)
        duration = time_ms() - started
        if artifact is not None and out:
            self.write_text(artifact, out)
        failed = exit_code is None or exit_code != 0
        return EngineResult(
            tool=self.name,
            version=self.version(),
            argv=argv,
            exit_code=exit_code,
            duration_ms=duration,
            stdout_excerpt=out[:_EXCERPT_BYTES],
            stderr_excerpt=err[:_EXCERPT_BYTES],
            status="error" if failed else "ok",
        )


def time_ms() -> int:
    import time

    return int(time.time() * 1000)
