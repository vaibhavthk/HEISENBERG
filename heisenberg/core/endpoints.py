"""Endpoint extraction (core/endpoints.py) - pure, in-process.

URL / host / WebSocket endpoints recovered from the DEX string pool (the
apkleaks triage idea, in-process). Cleartext endpoints feed the network
finding; hosts feed the SDK inventory.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from heisenberg.models.component import Endpoint

_URL_RE = re.compile(
    r"(?i)\b((?:https?|wss?|ftp|ftps|tcp|udp|ssl|tls)://[^\s\"'<>()\[\]]{3,200})"
)
_HOST_RE = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])\.)+[a-z]{2,24}\b"
)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

_SCHEME_PORT = {
    "http": 80, "https": 443, "ws": 80, "wss": 443,
    "ftp": 21, "ftps": 990, "tcp": None, "udp": None, "ssl": 443, "tls": 443,
}


@dataclass(frozen=True)
class EndpointSurface:
    endpoints: tuple[Endpoint, ...]
    hosts: tuple[str, ...]
    cleartext: tuple[Endpoint, ...]


def _normalise(raw: str) -> str:
    return raw.rstrip('.,;:!).?"\'`')


def extract(strings: tuple[str, ...]) -> EndpointSurface:
    """Extract endpoints and hosts from DEX strings (deduplicated, sorted)."""
    seen: dict[str, Endpoint] = {}
    hosts: set[str] = set()
    for text in strings:
        for match in _URL_RE.finditer(text):
            raw = _normalise(match.group(1))
            if "://" not in raw:
                continue
            scheme = raw.split("://", 1)[0].lower()
            rest = raw[len(scheme) + 3 :]
            authority, _, path = rest.partition("/")
            host = authority.split("@")[-1].split(":")[0] or None
            port = None
            if host and ":" in authority.split("@")[-1]:
                maybe_port = authority.split("@")[-1].rsplit(":", 1)[1]
                if maybe_port.isdigit():
                    port = int(maybe_port)
            if port is None:
                port = _SCHEME_PORT.get(scheme)
            key = raw.lower()
            if key not in seen:
                seen[key] = Endpoint(
                    raw=raw,
                    scheme=scheme,
                    host=host,
                    port=port,
                    path=f"/{path}" if path else None,
                    source="dex-string-pool",
                )
            if host:
                hosts.add(host.lower())

    endpoints = tuple(seen[k] for k in sorted(seen))
    cleartext = tuple(
        e
        for e in endpoints
        if e.scheme in ("http", "ws", "ftp", "tcp", "udp")
    )
    return EndpointSurface(
        endpoints=endpoints,
        hosts=tuple(sorted(hosts)),
        cleartext=cleartext,
    )


def host_inventory(strings: tuple[str, ...]) -> tuple[str, ...]:
    """Host names present in the pool (APIs, trackers, telemetry)."""
    hosts: set[str] = set()
    for text in strings:
        for match in _HOST_RE.finditer(text):
            hosts.add(match.group(0).lower())
        for match in _IPV4_RE.finditer(text):
            value = match.group(0)
            if all(0 <= int(part) <= 255 for part in value.split(".")):
                hosts.add(value)
    return tuple(sorted(hosts))


__all__ = ["EndpointSurface", "extract", "host_inventory"]
