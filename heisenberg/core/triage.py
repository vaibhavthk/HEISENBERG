"""Triage (core/triage.py) - in-process packer/obfuscation pre-classification.

Runs BEFORE any decompiler (the APKiD idea, in-process fallback): known
packer signatures in native-lib names and DEX strings, plus obfuscation
level from class-name entropy. Findings here are Tier 2 material ("built
to evade inspection") - conservative by design.
"""

from __future__ import annotations

from dataclasses import dataclass

from heisenberg.core.evidence import snippet_hash
from heisenberg.models.evidence import Evidence, EvidenceLocation
from heisenberg.models.finding import Confidence, Finding, Severity

DUMP_ARTIFACT = "triage/triage.dump.txt"

# Packer fingerprints (native lib names / strings - public, widely documented).
_PACKER_LIBS: tuple[tuple[str, str], ...] = (
    ("libjiagu.so", "360 Jiagu (Qihoo)"),
    ("libjiagu_a.so", "360 Jiagu (Qihoo)"),
    ("libDexHelper.so", "ijiami"),
    ("libexecmain.so", "Qihoo 360 Protect"),
    ("libprotectClass.so", "Bangcle"),
    ("libsecmain.so", "Bangcle/SecNeo"),
    ("libnqshield.so", "NetQin"),
    ("libmobisec.so", "Tencent Legu"),
    ("libtup.so", "Tencent Legu"),
    ("libnesec.so", "Tencent Legu"),
    ("libappexlib.so", "APKProtect"),
    ("libSecShell.so", "Ijiami"),
    ("libshellx.so", "Ijiami"),
    ("libkwssgmain.so", "Kiwi/KMS"),
    ("libkwsmain.so", "Kiwi/KMS"),
    ("libBugly.so", "Tencent Bugly (not a packer)"),
)

_STRIP_EXTENSIONS = ("dex", "apk", "jar")


@dataclass(frozen=True)
class TriageResult:
    findings: tuple[Finding, ...]
    obfuscation: str  # none | light | heavy | unknown
    packers: tuple[str, ...]
    dump_lines: tuple[str, ...]


def analyse(
    member_names: tuple[str, ...],
    dex_strings: tuple[str, ...],
    dex_types: tuple[str, ...],
    dex_count: int,
) -> TriageResult:
    """Classify the sample pre-decompile. Conservative: unknown -> unknown."""
    lines: list[str] = []
    findings: list[Finding] = []
    packers: list[str] = []

    def note(text: str) -> int:
        lines.append(text)
        return len(lines)

    all_names = "\n".join(member_names)
    for lib, packer in _PACKER_LIBS:
        if lib in all_names or lib in "\n".join(dex_strings[:5000]):
            packers.append(packer)
            line = note(f"packer: {packer} via {lib}")
            if "not a packer" not in packer:
                findings.append(
                    Finding(
                        id=f"HBS-TRI-{len(findings) + 1:03d}",
                        rule="HBS-TRI-PACKER",
                        title=f"Packer detected: {packer} ({lib}) - DEX content is likely encrypted/unpacked at runtime",
                        severity=Severity.HIGH,
                        tier_contribution=2,
                        confidence=Confidence.HIGH,
                        evidence=Evidence(
                            artifact=DUMP_ARTIFACT,
                            entity=lib,
                            location=EvidenceLocation(line=line),
                            snippet_hash=snippet_hash(lines[line - 1]),
                        ),
                        masvs=(),
                        m1_m10=("M7",),
                        remediation="Unpack with a dedicated engine (APKiD + unpacker) before judging the code inside.",
                        limits="static fingerprint: the payload itself was not unpacked",
                    )
                )

    # --- obfuscation level from class descriptors
    obfuscation = "unknown"
    if dex_types:
        total = len(dex_types)
        junk = sum(
            1
            for t in dex_types
            if len(t) <= 8 or t.count("/") <= 1 and len(t.rsplit("/", 1)[-1].rstrip(";")) <= 2
        )
        ratio = junk / total if total else 0
        obfuscation = "heavy" if ratio > 0.5 else "light" if ratio > 0.15 else "none"
        note(f"obfuscation: {obfuscation} short-name-ratio={ratio:.2f} types={total} dex_count={dex_count}")
        if obfuscation == "heavy":
            findings.append(
                Finding(
                    id=f"HBS-TRI-{len(findings) + 1:03d}",
                    rule="HBS-TRI-OBFUSCATION",
                    title="Heavy class-name obfuscation (majority of types are single/double chars)",
                    severity=Severity.LOW,
                    tier_contribution=1,
                    confidence=Confidence.LOW,
                    evidence=Evidence(
                        artifact=DUMP_ARTIFACT,
                        entity="dex-type-surface",
                        location=EvidenceLocation(line=len(lines)),
                        snippet_hash=snippet_hash(lines[-1]),
                    ),
                    masvs=(),
                    m1_m10=("M7",),
                    remediation="Deobfuscate with jadx's deobf pass or a mapping file; do not equate obfuscation with malware.",
                    limits="name-shape heuristic only (ProGuard/R8 is normal for production apps)",
                )
            )
    note(f"obfuscation-level: {obfuscation}")

    return TriageResult(findings=tuple(findings), obfuscation=obfuscation, packers=tuple(packers), dump_lines=tuple(lines))


__all__ = ["DUMP_ARTIFACT", "TriageResult", "analyse"]
