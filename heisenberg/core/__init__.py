"""Core analysis (core/). L1: pure, deterministic, silent.

Laws for this package (enforced by tests/test_layers.py):
  * functions take dataclasses or paths, return dataclasses from models/;
  * no printing, no argparse/click/typer/rich/fastmcp, no sys.exit;
  * no network, no LLM, no execution of the sample, no subprocess
    (engines do subprocess work; core orchestrates them via the registry);
  * every module is independently unit-testable with a fixture path.

Skeleton phase: deep scanner logic is stubbed with NotImplementedError
pointers to docs/MIGRATION.md. The law modules (tier, evidence verifier,
ledger bookkeeping, container probing) are real because the architecture
tests depend on them.
"""

from heisenberg.core import container, correlate, evidence, ledger, tier

__all__ = ["container", "correlate", "evidence", "ledger", "tier"]
