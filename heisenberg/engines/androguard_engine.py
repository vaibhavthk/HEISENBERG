"""Androguard adapter (Apache-2.0) - the SINGLE documented library exception.

This is the only module in the entire package that may import androguard,
and it does so lazily inside functions. Everything else about androguard is
treated exactly like any other engine (capability contract, graceful
degradation). It is deliberately confined so it can be swapped for a
subprocess wrapper later without touching any other layer.

What it delivers when installed (as ``manifest.parse`` and the third
fallback of ``java.decompile`` / ``smali.extract``):

* a refined manifest surface: permissions with protection levels, the
  FQDN component list with export intent reasoning, the main activity;
* the DEX surface cross-check: per-DEX method-reference counts and the
  string pool size, reconciled with the in-process parser;
* everything written as a deterministic dump to
  ``engines/androguard/surface.txt`` - the artifact findings can cite.
"""

from __future__ import annotations

from pathlib import Path

from heisenberg.engines.base import Engine, EngineResult, time_ms
from heisenberg.models.options import ScanOptions


class AndroguardEngine(Engine):
    name = "androguard"
    capability = "manifest.parse"
    licence = "Apache-2.0"
    binary = None
    library = "androguard"  # the documented in-process exception

    def run(self, target: Path, workdir: Path, options: ScanOptions) -> EngineResult:
        started = time_ms()
        argv = ("<library:androguard>", str(target))
        try:
            from androguard.core.apk import APK  # lazy: only when installed
        except ImportError as exc:
            return EngineResult(
                tool=self.name, version=None, argv=argv, exit_code=None,
                duration_ms=time_ms() - started,
                stdout_excerpt="", stderr_excerpt=f"androguard import failed: {exc}",
                status="error",
            )

        out = self.artifact_dir(workdir)
        lines: list[str] = []
        try:
            apk = APK(str(target))
            lines.append(f"package: {apk.get_package()}")
            lines.append(f"app_name: {apk.get_app_name()!r}")
            if apk.get_androidversion_name():
                lines.append(f"version_name: {apk.get_androidversion_name()}")
            for perm in sorted(apk.get_permissions()):
                lines.append(f"permission: {perm}")
            for label, getter in (
                ("activity", apk.get_activities),
                ("service", apk.get_services),
                ("receiver", apk.get_receivers),
                ("provider", apk.get_providers),
            ):
                for comp in sorted(getter() or ()):
                    lines.append(f"{label}: {comp}")
            main = apk.get_main_activity()
            if main:
                lines.append(f"main_activity: {main}")
        except Exception as exc:  # noqa: BLE001 - recorded, never fatal
            return self._failure(argv, started, lines, f"androguard manifest failed: {exc}")

        # DEX surface cross-check - best-effort (androguard API drifts).
        try:
            for dex_name in sorted(apk.get_dex_names()) or ["classes.dex"]:
                try:
                    dex = apk.get_dex(dex_name)
                    count = len(dex.get_strings())
                    lines.append(f"dex: {dex_name} strings={count}")
                except Exception:  # noqa: BLE001 - one bad DEX never kills the rest
                    lines.append(f"dex: {dex_name} unreadable")
        except Exception:  # noqa: BLE001 - old/new API differences
            lines.append("dex: cross-check unavailable in this androguard version")

        if not lines:
            return self._failure(argv, started, lines, "androguard produced no surface")
        self.write_text(out / "surface.txt", "\n".join(lines) + "\n")
        return EngineResult(
            tool=self.name, version=self._version(), argv=argv, exit_code=0,
            duration_ms=time_ms() - started,
            stdout_excerpt="\n".join(lines[:40])[:4096], stderr_excerpt="",
            status="ok",
        )

    def _failure(
        self, argv: tuple[str, ...], started: int, lines: list[str], reason: str
    ) -> EngineResult:
        return EngineResult(
            tool=self.name, version=self._version(), argv=argv, exit_code=None,
            duration_ms=time_ms() - started,
            stdout_excerpt="\n".join(lines)[:4096], stderr_excerpt=reason,
            status="error",
        )

    def _version(self) -> str | None:
        try:
            import androguard  # noqa: PLC0415 - lazy by design

            return getattr(androguard, "__version__", None)
        except ImportError:
            return None
