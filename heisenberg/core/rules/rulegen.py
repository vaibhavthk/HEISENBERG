"""Smali -> rebuild-proof regex generator (core/rules/rulegen.py).

Deterministic transformation, not scanner logic: registers (v0, p1) are
generalised to [vp]\\d+, goto/label suffixes are generalised, and the rest
is escaped. The output is a pattern that still matches the smali after a
rebuild renumbers registers and labels - rules that survive rebuilds.

Includes a built-in self-test (match / no-match) exactly as the spec
requires: the generator shows its own pattern with a match/no-match
self-test.
"""

from __future__ import annotations

import re

from heisenberg.models.result import RuleGenResult

_REGISTER = re.compile(r"\b[vp]\d+\b")
_LABEL = re.compile(r"(?<=:)[A-Za-z_]+\d+\b")
_HEX_CONST = re.compile(r"0x[0-9a-fA-F]+\b")


def smali_to_pattern(fragment: str) -> RuleGenResult:
    """Convert a smali fragment into a rebuild-proof regex + self-test."""
    body = fragment.strip()
    if not body:
        raise ValueError("empty smali fragment")

    # Generalise volatile tokens FIRST, then escape everything else.
    tokenised = _REGISTER.sub("\x00REG\x00", body)
    tokenised = _LABEL.sub("\x00LBL\x00", tokenised)
    tokenised = _HEX_CONST.sub("\x00HEX\x00", tokenised)

    escaped = re.escape(tokenised)
    escaped = escaped.replace(re.escape("\x00REG\x00"), r"[vp]\d+")
    escaped = escaped.replace(re.escape("\x00LBL\x00"), r"[A-Za-z_]+\d+")
    escaped = escaped.replace(re.escape("\x00HEX\x00"), r"0x[0-9a-fA-F]+")
    pattern = r"(?m)^.*" + escaped + r".*$"

    # Self-test 1: the pattern matches the original fragment.
    matched_original = re.search(pattern, body) is not None

    # Self-test 2: the pattern matches a rebuilt variant where registers
    # and labels were renumbered (v0 -> v17, p3 -> p9, :goto_12 -> :goto_47).
    renumbered = _REGISTER.sub(lambda m: ("v17" if m.group(0)[0] == "v" else "p9"), body)
    renumbered = _LABEL.sub(lambda m: m.group(0).rstrip("0123456789") + "47", renumbered)
    matched_renumbered = re.search(pattern, renumbered) is not None

    # Self-test 3 (negative control): the pattern must NOT match unrelated
    # smali.
    unrelated = ".method public synthetic $n$f$MainActivity$1;()V\n.end method"
    negative = re.search(pattern, unrelated) is None

    return RuleGenResult(
        pattern=pattern,
        self_test_matched_original=matched_original,
        self_test_matched_renumbered=matched_renumbered,
        self_test_negative=negative,
    )
