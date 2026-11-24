"""Renderer + facade behaviour tests (tests/test_renderers.py).

Covers: SARIF 2.1.0 structural compliance, the JSON round-trip hydrator
(cache correctness), render dispatch, scan DoD shape, exit-gate inputs and
the smali rule generator self-test.
"""

from __future__ import annotations

import json

from heisenberg import api
from heisenberg.models.options import OutputFormat, ScanOptions
from heisenberg.report import jsonr, render, sarif


def test_scan_definition_of_done_shape(fixture_apk) -> None:
    result = api.scan(fixture_apk, options=ScanOptions())
    assert result.schema_version == 1
    # A manifest-less fake zip is an invalid APK: honestly flagged (tier 2
    # via verified integrity/unsigned findings), never silently clean.
    assert result.tier.value in (1, 2)
    for finding in result.findings:
        assert finding.verified is True or finding.verified is False
    entries = result.ledger.entries
    assert entries, "ledger must list every capability"
    statuses = {entry.status for entry in entries}
    assert "not_checked" in statuses  # engine-backed rows degrade honestly
    covered = {entry.capability for entry in entries if entry.status == "covered"}
    assert "container.parse" in covered
    assert "evidence.verify" in covered
    assert result.limits
    assert result.sha256 and len(result.sha256) == 64


def test_scan_is_cached_and_stable(fixture_apk) -> None:
    first = api.scan(fixture_apk, options=ScanOptions())
    second = api.scan(fixture_apk, options=ScanOptions())
    assert jsonr.render(first) == jsonr.render(second)


def test_sarif_structural_compliance(fixture_apk) -> None:
    result = api.scan(fixture_apk, options=ScanOptions())
    text = sarif.render(result)
    doc = json.loads(text)
    assert doc["version"] == "2.1.0"
    assert "$schema" in doc and "sarif" in doc["$schema"]
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "heisenberg"
    assert driver["version"]
    assert isinstance(run["results"], list)
    assert "properties" in run and "tier" in run["properties"]


def test_markdown_and_html_nonempty(fixture_apk) -> None:
    result = api.scan(fixture_apk, options=ScanOptions())
    for fmt in (OutputFormat.MARKDOWN, OutputFormat.HTML, OutputFormat.CYCLONEDX, OutputFormat.JSON, OutputFormat.SARIF):
        text = render(result, fmt)
        assert isinstance(text, str) and text.strip()


def test_render_rejects_unknown_format(fixture_apk) -> None:
    result = api.scan(fixture_apk, options=ScanOptions())
    class Bogus:  # noqa: N801 - deliberately not an OutputFormat
        pass
    try:
        render(result, Bogus())  # type: ignore[arg-type]
    except ValueError:
        return
    raise AssertionError("render() must raise ValueError for unknown formats")


def test_hydrator_round_trip_is_byte_stable(fixture_apk) -> None:
    result = api.scan(fixture_apk, options=ScanOptions())
    text = jsonr.render(result)
    clone = jsonr.scan_result_from_json(text)
    assert jsonr.render(clone) == text


def test_inspect_is_quicker_but_honest(fixture_apk) -> None:
    result = api.inspect_package(fixture_apk, options=ScanOptions())
    assert result.tier.value == 1
    assert result.engines_used == ()
    not_checked = [e for e in result.ledger.entries if e.status == "not_checked"]
    assert not_checked, "inspect must state what it did not run"


def test_diff_of_same_file_has_no_entries(fixture_apk) -> None:
    result = api.diff(fixture_apk, fixture_apk, options=ScanOptions())
    assert result.entries == ()
    assert result.old_sha256 == result.new_sha256


def test_rulegen_self_test() -> None:
    fragment = (
        "const-string v0, \"secret\"\n"
        "invoke-virtual {p1, v0}, Lcom/acme/Vault;->encrypt(Ljava/lang/String;)Ljava/lang/String;\n"
        "goto :goto_12\n"
    )
    result = api.rulegen(fragment)
    assert result.self_test_matched_original
    assert result.self_test_matched_renumbered
    assert result.self_test_negative
    assert "[vp]\\d+" in result.pattern


def test_masvs_all_inconclusive_without_evidence(fixture_apk) -> None:
    report = api.masvs(fixture_apk, group=None, options=ScanOptions())
    assert len(report.controls) == 24
    assert all(control.status == "inconclusive" for control in report.controls)
    network = api.masvs(fixture_apk, group="NETWORK", options=ScanOptions())
    assert len(network.controls) == 2


def test_usage_error_for_missing_file(tmp_path) -> None:
    import pytest

    with pytest.raises(api.UsageError):
        api.scan(tmp_path / "nope.apk", options=ScanOptions())
