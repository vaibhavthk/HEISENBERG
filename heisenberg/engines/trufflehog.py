"""TruffleHog adapter - secret / credential detection (AGPL-3.0). Subprocess only.

CLI contract (verified against the v3 CLI):
``trufflehog filesystem <apk> --json --no-verification`` streams one JSON
object per finding on stdout. Verification stays OFF because the scanner
is offline by default - ``--no-verification`` gives candidates only, and
that honesty flows through to the finding's ``limits`` text. Plaintext
never crosses this adapter's boundary into results: the raw stdout is
preserved ONLY as the local workspace artifact; the finding-facing dump is
masked by core/engine_findings.py (redaction by design, tested by
tests/test_redaction.py).
"""

from __future__ import annotations

from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.models.options import ScanOptions


class TrufflehogEngine(Engine):
    name = "trufflehog"
    capability = "secrets.detect"
    licence = "AGPL-3.0"
    binary = "trufflehog"
    version_flag = ("--version",)

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        out = self.artifact_dir(workdir)
        argv = (
            "trufflehog", "filesystem", str(target),
            "--json", "--no-verification",
        )
        result = self._invoke(
            argv, options.engine_timeout_s, artifact=out / "stdout.raw.txt"
        )
        # NOTE: trufflehog exits 183 (findings found) / 0 (clean). Any
        # non-zero exit with captured output is still a completed run for
        # us: the report is what matters, the gate is ours, not theirs.
        if result.exit_code not in (0, None) and result.stdout_excerpt:
            import dataclasses

            result = dataclasses.replace(result, status="ok")
        return result
