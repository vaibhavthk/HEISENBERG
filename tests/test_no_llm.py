"""The No-LLM Law (tests/test_no_llm.py).

AST scan + raw text scan over heisenberg/: no import, no identifier, not
even a string mentioning an LLM vendor. The deterministic core must never
call an LLM - enforced by test, not by promise.
"""

from __future__ import annotations

import ast
import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parents[1]
PKG = REPO / "heisenberg"

LLM_IDENTIFIERS = (
    "openai",
    "anthropic",
    "litellm",
    "google.generativeai",
    "mistralai",
    "cohere",
    "ollama",
)

_PATTERN = re.compile(
    r"^(" + "|".join(re.escape(name) for name in LLM_IDENTIFIERS) + r")(\.|$)"
)


def test_no_llm_imports_or_names() -> None:
    offenders: list[str] = []
    for py in sorted(PKG.rglob("*.py")):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if _PATTERN.match(alias.name):
                        offenders.append(f"{py.relative_to(REPO)}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if _PATTERN.match(node.module):
                    offenders.append(f"{py.relative_to(REPO)}: from {node.module} import ...")
            elif isinstance(node, ast.Name):
                if _PATTERN.match(node.id):
                    offenders.append(f"{py.relative_to(REPO)}: name '{node.id}'")
    assert not offenders, (
        "the core must never call an LLM - offenders:\n" + "\n".join(offenders)
    )


def test_no_llm_vendor_tokens_in_source() -> None:
    offenders: list[str] = []
    for py in sorted(PKG.rglob("*.py")):
        text = py.read_text(encoding="utf-8").lower()
        for token in LLM_IDENTIFIERS:
            if token in text:
                offenders.append(f"{py.relative_to(REPO)}: contains '{token}'")
    assert not offenders, (
        "the package must not even mention LLM vendors - offenders:\n" + "\n".join(offenders)
    )
