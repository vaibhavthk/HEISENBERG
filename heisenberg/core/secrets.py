"""Secret detection (core/secrets.py) - pure, in-process, redacted by design.

Pattern triage over the DEX string pool (the TruffleHog/secrets idea,
offline: candidates only, never verified live - ``verified_live`` stays
None unless a verifier engine says otherwise).

Redaction law: the plaintext NEVER leaves this module. The public face of
a secret is type + fingerprint (sha256 prefix) + a masked preview.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from heisenberg.models.component import Secret
from heisenberg.models.finding import Confidence, Finding, Severity

DUMP_ARTIFACT = "secrets/secrets.dump.txt"

_PATTERNS: tuple[tuple[str, str, Severity, re.Pattern[str]], ...] = (
    (
        "google-api-key",
        "Google API key (AIza...)",
        Severity.HIGH,
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ),
    (
        "aws-access-key",
        "AWS access key id (AKIA...)",
        Severity.HIGH,
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "github-token",
        "GitHub token (ghp_...)",
        Severity.HIGH,
        re.compile(r"\bgh[pousr]_[0-9A-Za-z]{20,64}\b"),
    ),
    (
        "slack-token",
        "Slack token (xox...)",
        Severity.HIGH,
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,60}\b"),
    ),
    (
        "stripe-key",
        "Stripe live key",
        Severity.HIGH,
        re.compile(r"\b[srp]k_live_[0-9A-Za-z]{16,64}\b"),
    ),
    (
        "twilio-key",
        "Twilio API key",
        Severity.HIGH,
        re.compile(r"\bSK[0-9a-f]{32}\b"),
    ),
    (
        "sendgrid-key",
        "SendGrid API key",
        Severity.MEDIUM,
        re.compile(r"\bSG\.[0-9A-Za-z\-_]{16,32}\.[0-9A-Za-z\-_]{16,64}\b"),
    ),
    (
        "google-oauth",
        "Google OAuth refresh token",
        Severity.HIGH,
        re.compile(r"\b1//[0-9A-Za-z\-_]{20,120}\b"),
    ),
    (
        "jwt",
        "Hardcoded JWT",
        Severity.MEDIUM,
        re.compile(r"\beyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\b"),
    ),
    (
        "private-key",
        "Private key material",
        Severity.CRITICAL,
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ),
    (
        "url-credentials",
        "Credentials embedded in a URL",
        Severity.MEDIUM,
        re.compile(r"[a-z][a-z0-9+.-]*://[^\s/@:]{2,}:[^\s@/]{2,}@"),
    ),
    (
        "firebase-legacy",
        "Firebase / web API key pattern",
        Severity.MEDIUM,
        re.compile(r"\bAIzaSy[0-9A-Za-z\-_]{33}\b"),
    ),
)


@dataclass(frozen=True)
class SecretScan:
    secrets: tuple[Secret, ...]
    findings: tuple[Finding, ...]
    dump_lines: tuple[str, ...]


def _redact(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "***"
    return f"{value[:4]}...{value[-2:]} ({len(value)} chars)"


def scan_strings(strings: tuple[str, ...]) -> SecretScan:
    """Scan DEX strings for secret candidates. Plaintext never leaves."""
    secrets: list[Secret] = []
    findings: list[Finding] = []
    lines: list[str] = []

    from heisenberg.core.evidence import snippet_hash
    from heisenberg.models.evidence import Evidence, EvidenceLocation

    for secret_type, title, severity, pattern in _PATTERNS:
        for index, text in enumerate(strings):
            match = pattern.search(text)
            if not match:
                continue
            value = match.group(0)
            fingerprint = hashlib.sha256(value.encode()).hexdigest()[:12]
            # The dump stores the REDACTED form only.
            lines.append(f"line {index + 1}: {secret_type} {fingerprint} {_redact(value)}")
            secrets.append(
                Secret(
                    type=secret_type,
                    fingerprint=fingerprint,
                    preview=_redact(value),
                    artifact="dex/classes.dex.strings.txt",
                    line=index + 1,
                    severity=severity.value if severity != Severity.NONE else None,
                    verified_live=None,
                )
            )
            findings.append(
                Finding(
                    id=f"HBS-SECRET-{len(findings) + 1:03d}",
                    rule=f"HBS-SECRET-{secret_type}",
                    title=f"{title} embedded in the DEX string pool",
                    severity=severity,
                    tier_contribution=2,
                    confidence=Confidence.MEDIUM,
                    evidence=Evidence(
                        artifact="dex/classes.dex.strings.txt",
                        entity=f"string[{index + 1}]",
                        location=EvidenceLocation(line=index + 1),
                        snippet_hash=snippet_hash(text),
                    ),
                    masvs=("MASVS-STORAGE-1",),
                    m1_m10=("M1",),
                    remediation="Move the credential to a server-side proxy or Android Keystore-backed storage; rotate the exposed key.",
                    limits="offline candidate only: not verified live (verification requires network; run a verifier engine)",
                )
            )
            break  # one hit per pattern per string pool (dedupe)

    return SecretScan(secrets=tuple(secrets), findings=tuple(findings), dump_lines=tuple(lines))


__all__ = ["DUMP_ARTIFACT", "SecretScan", "scan_strings"]
