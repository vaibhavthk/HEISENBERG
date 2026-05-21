"""Capability contracts (engines/registry.py).

The registry maps a capability string to an ORDERED list of engine adapters.
Requesting ``java.decompile`` tries jadx first, then apktool, then
androguard. If every adapter is unavailable, the caller gets a structured
``EngineUnavailable`` - never an exception that looks like success.
"""

from __future__ import annotations

import dataclasses

from heisenberg.engines.androguard_engine import AndroguardEngine
from heisenberg.engines.apkid import ApkidEngine
from heisenberg.engines.apktool import ApktoolEngine
from heisenberg.engines.base import Engine, EngineResult
from heisenberg.engines.capa import CapaEngine
from heisenberg.engines.floss import FlossEngine
from heisenberg.engines.grype import GrypeEngine
from heisenberg.engines.jadx import JadxEngine
from heisenberg.engines.quark import QuarkEngine
from heisenberg.engines.semgrep import SemgrepEngine
from heisenberg.engines.sootup_engine import SootUpEngine
from heisenberg.engines.syft import SyftEngine
from heisenberg.engines.trufflehog import TrufflehogEngine


@dataclasses.dataclass(frozen=True)
class EngineUnavailable:
    """Structured 'no engine could serve this capability' answer."""

    capability: str
    tried: tuple[str, ...]

    def reason(self) -> str:
        tried = ", ".join(self.tried) if self.tried else "none registered"
        return f"engine unavailable for capability '{self.capability}' (tried: {tried})"


# capability -> ordered adapter classes (contract list).
CAPABILITY_CATALOGUE: dict[str, tuple[type[Engine], ...]] = {
    "java.decompile": (JadxEngine, ApktoolEngine, AndroguardEngine),
    "smali.extract": (ApktoolEngine, AndroguardEngine),
    "packer.identify": (ApkidEngine,),
    "manifest.parse": (AndroguardEngine,),
    "taint.rules": (SemgrepEngine,),
    "taint.dataflow": (SootUpEngine,),
    "behaviour.rules": (QuarkEngine,),
    "secrets.detect": (TrufflehogEngine,),
    "sbom.generate": (SyftEngine,),
    "cve.scan": (GrypeEngine,),
    "native.capabilities": (CapaEngine,),
    "native.strings": (FlossEngine,),
}

CAPABILITY_LABELS: dict[str, str] = {
    "java.decompile": "DEX -> Java decompilation",
    "smali.extract": "Smali + resource extraction",
    "packer.identify": "Packer / obfuscator / compiler identification",
    "manifest.parse": "Binary AndroidManifest.xml parsing",
    "taint.rules": "Taint rule execution on decompiled sources",
    "taint.dataflow": "Interprocedural source->sink dataflow (SootUp IFDS)",
    "behaviour.rules": "Behavioural rule analysis",
    "secrets.detect": "Secret / credential detection",
    "sbom.generate": "CycloneDX SBOM generation",
    "cve.scan": "CVE + EPSS / KEV matching",
    "native.capabilities": "Native .so capability analysis",
    "native.strings": "Native obfuscated string recovery",
}

_INSTANCES: dict[str, Engine] = {}


def resolve(capability: str) -> Engine | EngineUnavailable:
    """First available engine for a capability, or a structured miss."""
    tried: list[str] = []
    for cls in CAPABILITY_CATALOGUE.get(capability, ()):  # type: ignore[union-attr]
        engine = _INSTANCES.get(cls.name)
        if engine is None:
            engine = cls()  # type: ignore[abstract-class]
            _INSTANCES[cls.name] = engine
        if engine.available():
            return engine
        tried.append(engine.name)
    return EngineUnavailable(capability=capability, tried=tuple(tried))


def engine_backed_capabilities() -> tuple[str, ...]:
    return tuple(CAPABILITY_CATALOGUE.keys())


def all_engines() -> list[Engine]:
    """Every registered adapter (for `heisenberg doctor`)."""
    out: list[Engine] = []
    for classes in CAPABILITY_CATALOGUE.values():
        for cls in classes:
            engine = _INSTANCES.get(cls.name)
            if engine is None:
                engine = cls()  # type: ignore[abstract-class]
                _INSTANCES[cls.name] = engine
            if engine not in out:
                out.append(engine)
    return out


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
