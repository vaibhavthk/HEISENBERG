"""CycloneDX renderer (report/cyclonedx.py) - CycloneDX 1.5 JSON SBOM.

Components come from the in-process DEX namespace inventory (the seed);
a Syft engine refines the list through the capability contract and the
facade refreshes it - this renderer just renders whatever the models
carry. Tracker/ads SDKs are flagged as property tags.
"""

from __future__ import annotations

import json

from heisenberg import __version__
from heisenberg.models.result import ScanResult


def render(result: ScanResult) -> str:
    components = []
    for sdk in result.sdks:
        component: dict = {
            "type": "library",
            "name": sdk.name,
            "bom-ref": f"heisenberg:{sdk.name}",
            "properties": [
                {"name": "heisenberg:kind", "value": sdk.kind or "library"},
                {"name": "heisenberg:evidence", "value": sdk.evidence or "n/a"},
            ],
        }
        if sdk.tracker:
            component["tags"] = ["tracker"]
        components.append(component)

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": result.created_at,
            "tools": {"components": [{"type": "application", "name": "heisenberg", "version": __version__}]},
            "properties": [
                {"name": "heisenberg:target", "value": result.path},
                {"name": "heisenberg:sha256", "value": result.sha256 or "unknown"},
                {"name": "heisenberg:package-name", "value": result.package_name or "unknown"},
                {"name": "heisenberg:tier", "value": str(result.tier.value)},
                {"name": "heisenberg:coverage", "value": f"{sum(1 for e in result.ledger.entries if e.status == 'covered')}/{len(result.ledger.entries)}"},
            ],
        },
        "components": components,
    }
    if result.signer and result.signer.reference_key:
        document["metadata"]["properties"].append(
            {"name": "heisenberg:signer-reference-key", "value": result.signer.reference_key}
        )
    return json.dumps(document, indent=2, ensure_ascii=False)
