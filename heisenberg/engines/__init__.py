"""Engine adapters (engines/). L0: subprocess adapters ONLY.

Every adapter declares its licence; ``heisenberg doctor`` reports them and
tests/test_licences.py fails the build if a GPL/AGPL-only engine were ever
imported in-process (all of them are subprocess-only; androguard is the
single documented Apache-2.0 library exception, confined to
androguard_engine.py).
"""

from heisenberg.engines.base import Engine, EngineResult
from heisenberg.engines.registry import (
    CAPABILITY_CATALOGUE,
    CAPABILITY_LABELS,
    EngineUnavailable,
    all_engines,
    engine_backed_capabilities,
    resolve,
)

__all__ = [
    "CAPABILITY_CATALOGUE",
    "CAPABILITY_LABELS",
    "Engine",
    "EngineResult",
    "EngineUnavailable",
    "all_engines",
    "engine_backed_capabilities",
    "resolve",
]
