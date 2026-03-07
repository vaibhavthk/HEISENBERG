"""native analysis (core/native.py) - L1 skeleton stub.

Pure deterministic analysis. Deep scanner logic is intentionally NOT
implemented in the skeleton phase: migrating the legacy analyzer's working
logic into this module is the next step (docs/MIGRATION.md), and writing
new scanner logic is out of scope. The facade degrades gracefully and the
coverage ledger records this capability as not_checked.
"""

from __future__ import annotations


def analyse(*args: object, **kwargs: object) -> None:
    raise NotImplementedError(
        "core.native.analyse is a skeleton stub; scanner logic lands with the "
        "legacy migration (docs/MIGRATION.md)"
    )
