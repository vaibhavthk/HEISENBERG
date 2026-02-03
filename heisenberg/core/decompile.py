"""Decompile capability contract (core/decompile.py).

The contract: request ``java.decompile`` from the registry and get either
an engine instance (jadx, then apktool, then androguard) or a structured
``EngineUnavailable``. The jadx retry chain (auto -> simple -> per-DEX) is
APKHunt-inspired orchestration that lands with the migration phase.
"""

from __future__ import annotations

import dataclasses

from heisenberg.engines.registry import EngineUnavailable, resolve


@dataclasses.dataclass(frozen=True)
class DecompilePlan:
    capability: str
    engine_name: str | None
    fallbacks: tuple[str, ...]
    unavailable_reason: str | None = None

    @property
    def ok(self) -> bool:
        return self.engine_name is not None


def plan_decompile() -> DecompilePlan:
    """Resolve the decompile contract without executing anything."""
    resolved = resolve("java.decompile")
    if isinstance(resolved, EngineUnavailable):
        return DecompilePlan(
            capability="java.decompile",
            engine_name=None,
            fallbacks=resolved.tried,
            unavailable_reason=resolved.reason(),
        )
    return DecompilePlan(
        capability="java.decompile",
        engine_name=resolved.name,
        fallbacks=(),
    )
