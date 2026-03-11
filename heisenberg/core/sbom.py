"""SBOM seed (core/sbom.py) - in-process SDK inventory from DEX namespaces.

Produces the CycloneDX seed inventory: package namespaces derived from the
type descriptors, with class counts (the Syft idea, in-process fallback).
An installed Syft engine replaces/refines this list via the capability
contract - the renderer consumes the same models either way.
"""

from __future__ import annotations

from dataclasses import dataclass

from heisenberg.models.component import Sdk


@dataclass(frozen=True)
class SbomSeed:
    components: tuple[Sdk, ...]
    namespace_count: int


_IGNORED_ROOTS = frozenset({
    "android", "androidx", "java", "javax", "kotlin", "kotlinx", "sun",
    "com", "org", "net", "io", "de", "fr", "it", "ru", "zh", "cn", "uk",
    "android/support", "lombok",
})


def seed_from_types(dex_types: tuple[str, ...], known_sdks: tuple[Sdk, ...] = ()) -> SbomSeed:
    """Group DEX types into library namespaces with class counts."""
    counts: dict[str, int] = {}
    for descriptor in dex_types:
        if not descriptor.startswith("L"):
            continue
        path = descriptor[1:].rstrip(";").rsplit("/", 1)
        if len(path) < 2:
            continue
        pkg = path[0]
        parts = pkg.split("/")
        if len(parts) < 2 or parts[0] in _IGNORED_ROOTS:
            continue
        # Obfuscated namespaces (single-char segments) are noise, not libraries.
        if any(len(part) < 2 for part in parts[:2]):
            continue
        key = "/".join(parts[:2]).replace("/", ".")
        counts[key] = counts.get(key, 0) + 1

    known = {s.name.lower(): s for s in known_sdks}
    components: list[Sdk] = []
    for ns in sorted(counts):
        lookup = ns.lower().replace(".", "/")
        match = None
        for name, sdk in known.items():
            if sdk.evidence and lookup in sdk.evidence.replace(":", "").lower():
                match = sdk
                break
        components.append(
            Sdk(
                name=match.name if match else ns,
                version=None,
                kind=match.kind if match else "library",
                tracker=match.tracker if match else False,
                evidence=f"classes:{counts[ns]}",
            )
        )
    return SbomSeed(components=tuple(components), namespace_count=len(counts))


__all__ = ["SbomSeed", "seed_from_types"]
