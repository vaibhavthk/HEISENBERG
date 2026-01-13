"""Component dataclasses (models/component.py).

Extracted APK inventory: manifest components, permissions, SDKs, network
endpoints, secret candidates. Populated by core analysis; rendered by
report/; paged by mcp/.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ExportReason(StrEnum):
    WHY = "declared-exported"
    INTENT = "intent-filter"
    IMPLICIT = "implicit-capability"
    DANGEROUS = "dangerous-permission-guarded"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Component:
    """Android manifest component (activity / service / receiver / provider)."""

    kind: str  # activity | service | receiver | provider
    name: str
    exported: bool = False
    export_reason: str | None = None
    permission: str | None = None
    intent_actions: tuple[str, ...] = ()
    deep_links: tuple[str, ...] = ()
    debuggable: bool | None = None


@dataclass(frozen=True)
class Permission:
    """Declared permission + whether API usage was observed for it."""

    name: str
    protection_level: str | None = None
    declared: bool = True
    used: bool | None = None  # None = usage analysis pending


@dataclass(frozen=True)
class Sdk:
    """Detected SDK / library inventory entry."""

    name: str
    version: str | None = None
    kind: str | None = None  # tracker | ads | analytics | crash | network | ...
    tracker: bool = False
    evidence: str | None = None  # artifact/entity reference


@dataclass(frozen=True)
class Endpoint:
    """Extracted URL / host / IP / WebSocket endpoint."""

    raw: str
    scheme: str | None = None
    host: str | None = None
    port: int | None = None
    path: str | None = None
    source: str | None = None  # entity that referenced it


@dataclass(frozen=True)
class Secret:
    """Secret candidate. Preview only - values are redacted by design."""

    type: str  # api-key | token | password | private-key | aws | firebase | ...
    fingerprint: str | None = None  # sha256 prefix of the full value
    preview: str | None = None  # first chars, redacted
    artifact: str | None = None
    line: int | None = None
    severity: str | None = None
    verified_live: bool | None = None  # set only by verifier engines, never guessed


@dataclass(frozen=True)
class ManifestInfo:
    """Parsed AndroidManifest.xml summary (core/manifest.py output).

    ``parse_status`` keeps the failure honest: "parsed", "missing" or
    "unreadable" - an absent manifest is a ledger row, not a crash.
    """

    parse_status: str = "missing"  # parsed | missing | unreadable
    package: str | None = None
    version_name: str | None = None
    version_code: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    debuggable: bool | None = None
    allow_backup: bool | None = None
    uses_cleartext_traffic: bool | None = None
    compile_sdk_version: int | None = None


@dataclass(frozen=True)
class SignerInfo:
    """Signer identity extracted in-process (core/identity.py).

    ``reference_key`` is the sha256 of the signer certificate DER - a
    stable identity that survives cosmetic changes (the reference-key
    idea): same signer cert, same key.
    """

    scheme: str = "unsigned"  # v1 | v2 | v3 | combos | unsigned | mixed
    cert_subject: str | None = None  # "CN=...,O=..." of the first signer cert
    cert_serial: str | None = None
    cert_sha256: str | None = None
    reference_key: str | None = None  # "refkey:<hex16>"
    algorithms: tuple[str, ...] = ()  # e.g. ("rsassa-pss-sha256",)
    valid: bool | None = None  # None = cryptographic validation not performed


@dataclass(frozen=True)
class DexInfo:
    """String/type/method reference surface of one package (core/dex.py).

    Kept as tuples so the whole result stays immutable and JSON-safe.
    ``parse_status`` keeps partial failures honest.
    """

    parse_status: str = "missing"  # parsed | partial | unreadable | missing
    dex_count: int = 0
    strings: tuple[str, ...] = ()
    types: tuple[str, ...] = ()  # descriptors: Lcom/example/Main;
    method_refs: tuple[str, ...] = ()  # "Lcls;->methodName"
    field_refs: tuple[str, ...] = ()  # "Lcls;->fieldName"
    class_defs: int = 0
