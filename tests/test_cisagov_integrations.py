"""CISAGov integration tests (tests/test_cisagov_integrations.py).

Covers the three integrations kept from the CISAGov review:
  * kev-data snapshot: import, lookup, scan-time CVE enrichment - which
    escalates severity but NEVER the Evidence Tier (the review's own
    limitation note, enforced);
  * vulnrichment checkout import + CVE finding context;
  * ioc-scanner-style hash matching: whole-file tier 4, member tier 2,
    no-match tier 1 with the "this list only" caveat, and the no-bundled-
    hashes law (nothing scans without an operator list).

All hermetic: fixture snapshot/index files, no network.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import zipfile

import pytest

from heisenberg import api
from heisenberg.models.options import ScanOptions

KEV_SNAPSHOT = {
    "title": "CISA Catalog of Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12-01",
    "dateReleased": "2026-12-01T00:00:00.0000Z",
    "count": 2,
    "vulnerabilities": [
        {
            "cveID": "CVE-2026-0001",
            "vendorProject": "Acme",
            "product": "Widget",
            "vulnerabilityName": "Acme Widget RCE",
            "dateAdded": "2026-12-01",
            "shortDescription": "Acme Widget contains a remote code execution vulnerability.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2026-12-22",
            "knownRansomwareCampaignUse": "Known",
            "notes": "",
            "cwes": ["CWE-94"],
        },
        {
            "cveID": "CVE-2026-0002",
            "vendorProject": "Beta",
            "product": "Lib",
            "vulnerabilityName": "Beta Lib XSS",
            "dateAdded": "2026-12-02",
            "shortDescription": "Beta Lib contains a cross-site scripting vulnerability.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2026-12-23",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "",
            "cwes": ["CWE-79"],
        },
    ],
}

FAKE_GRYPE = (
    "#!/usr/bin/env python3\n"
    "import json\n"
    "print(json.dumps({'matches': [{'vulnerability': {'id': 'CVE-2026-0001',\n"
    " 'severity': 'High'}, 'artifact': {'name': 'libokhttp', 'version': '3.12.0'}},\n"
    " {'vulnerability': {'id': 'CVE-2026-9999', 'severity': 'Low'},\n"
    " 'artifact': {'name': 'libother', 'version': '1.0'}}],\n"
    " 'source': {'target': {'path': 'x'}}}))\n"
)


def _write_snapshot(cache: pathlib.Path) -> None:
    (cache / "kev.json").write_text(json.dumps(KEV_SNAPSHOT), encoding="utf-8")


def _fake_grype_env(tmp_path, monkeypatch, cache: pathlib.Path) -> None:
    _write_snapshot(cache)
    fake_dir = tmp_path / "fakebin"
    fake_dir.mkdir(parents=True, exist_ok=True)
    script = fake_dir / "grype"
    script.write_text(FAKE_GRYPE)
    script.chmod(script.stat().st_mode | 0o111)
    monkeypatch.setenv("HEISENBERG_ENGINES_ALLOW", "grype")
    monkeypatch.setenv("PATH", f"{fake_dir}:/usr/bin:/bin")
    monkeypatch.setenv("HEISENBERG_CACHE", str(cache))


# -- KEV snapshot: import + lookup ------------------------------------------


def test_kev_import_from_snapshot_text(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))

    info = api.kev_update(json.dumps(KEV_SNAPSHOT), source="local-file")
    assert info["entries"] == 2
    assert info["catalog_version"] == "2026.12-01"

    entry = api.kev_match("cve-2026-0001")  # case-insensitive
    assert entry is not None
    assert entry["vendor"] == "Acme"
    assert entry["ransomware_use"] == "Known"
    assert api.kev_match("CVE-2026-4321") is None


# the CLI layer owns the network: the fetch helper resolves sources offline

def test_kev_cli_fetches_local_file(tmp_path, monkeypatch) -> None:
    from heisenberg.cli import kev as cli_kev

    snapshot_file = tmp_path / "kev.json"
    snapshot_file.write_text(json.dumps(KEV_SNAPSHOT), encoding="utf-8")
    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))

    text = cli_kev._fetch(str(snapshot_file))
    assert json.loads(text)["count"] == 2


def test_kev_cli_fetch_rejects_unknown_source(tmp_path, monkeypatch) -> None:
    from heisenberg.cli import kev as cli_kev

    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))
    with pytest.raises(api.HeisenbergError):
        cli_kev._fetch(str(tmp_path / "nope.json"))


def test_kev_update_rejects_garbage(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))
    with pytest.raises(api.HeisenbergError):
        api.kev_update("not json at all", source="garbage")


# -- scan-time KEV enrichment: severity yes, tier NEVER ----------------------


def test_kev_enrichment_escalates_severity_never_the_tier(
    tmp_path, monkeypatch, demo_bad_apk
) -> None:
    cache = tmp_path / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    _fake_grype_env(tmp_path, monkeypatch, cache)

    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=91))
    kev_finding = next(f for f in result.findings if "CVE-2026-0001" in (f.title or ""))
    plain_finding = next(f for f in result.findings if "CVE-2026-9999" in (f.title or ""))

    assert "[CISA KEV]" in kev_finding.title
    assert "MASVS-CODE-3" in kev_finding.masvs
    assert "KEV-listed since 2026-12-01" in (kev_finding.limits or "")
    assert "does not prove this app executes the vulnerable path" in (kev_finding.limits or "")
    assert "ransomware campaigns use it" in (kev_finding.limits or "")

    # tier contribution unchanged: KEV is prioritisation, never evidence
    assert kev_finding.tier_contribution == 1
    assert plain_finding.tier_contribution == 1
    assert "[CISA KEV]" not in plain_finding.title
    assert result.tier.value < 4, "a KEV match must never manufacture a tier"

    # enriched evidence still re-verifies on disk
    assert kev_finding.verified


def test_scan_without_snapshot_leaves_findings_alone(
    tmp_path, monkeypatch, demo_bad_apk
) -> None:
    cache = tmp_path / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    _fake_grype_env(tmp_path, monkeypatch, cache)
    (cache / "kev.json").unlink()  # no snapshot after all

    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=92))
    cve = next(f for f in result.findings if "CVE-2026-0001" in (f.title or ""))
    assert "[CISA KEV]" not in cve.title


# -- vulnrichment import + context ------------------------------------------


VULNRICH_RECORD = {
    "cveMetadata": {"cveId": "CVE-2026-0001", "state": "PUBLISHED"},
    "containers": {
        "cna": {
            "metrics": [
                {"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}
            ],
            "problemTypes": [
                {"descriptions": [{"cweId": "CWE-502", "description": "Deserialization"}]}
            ],
        },
        "adp": [
            {
                "metrics": [
                    {
                        "other": {
                            "type": "2",
                            "content": {
                                "type": "SSVC",
                                "options": [["Decision Point/Decision", "act"]],
                            },
                        }
                    }
                ]
            }
        ],
    },
}


def test_vulnrichment_import_and_cve_context(tmp_path, monkeypatch, demo_bad_apk) -> None:
    cache = tmp_path / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    checkout = tmp_path / "vulnrichment"
    (checkout / "2026").mkdir(parents=True)
    (checkout / "2026" / "CVE-2026-0001.json").write_text(
        json.dumps(VULNRICH_RECORD), encoding="utf-8"
    )
    monkeypatch.setenv("HEISENBERG_CACHE", str(cache))

    info = api.vulnrichment_import(checkout)
    assert info["records"] == 1

    _fake_grype_env(tmp_path, monkeypatch, cache)
    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=93))
    cve = next(f for f in result.findings if "CVE-2026-0001" in (f.title or ""))
    assert "vulnrichment: CVSS CRITICAL 9.8" in (cve.limits or "")
    assert "CWE-502" in (cve.limits or "")
    assert cve.tier_contribution == 1, "enrichment context is never tier evidence"


def test_vulnrichment_import_requires_records(tmp_path, monkeypatch) -> None:
    empty = tmp_path / "empty-checkout"
    empty.mkdir()
    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))
    with pytest.raises(api.UsageError):
        api.vulnrichment_import(empty)


# -- IoC hash scanning --------------------------------------------------------


def _apk_with_members(target: pathlib.Path) -> pathlib.Path:
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00binary-not-axml")
        archive.writestr("classes.dex", b"dex\n035\x00junk")
        archive.writestr("lib/arm64-v8a/libtest.so", b"\x7fELFbinaryjunk")
    return target


def test_ioc_whole_file_match_is_tier_4(tmp_path) -> None:
    target = _apk_with_members(tmp_path / "app.apk")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    ioc_list = f"# operator intelligence\nmirai.sample={digest}\n"

    report = api.ioc_scan(target, ioc_list)
    assert report.tier == 4
    assert report.indicators == 1
    assert report.matches[0].digest == digest
    assert report.matches[0].label == "mirai.sample"
    assert "signature match" in report.reason


def test_ioc_member_match_is_tier_2(tmp_path) -> None:
    target = _apk_with_members(tmp_path / "app.apk")
    member_bytes = b"\x7fELFbinaryjunk"
    digest = hashlib.sha256(member_bytes).hexdigest()
    ioc_list = f"embedded-bad-lib={digest}\n"

    report = api.ioc_scan(target, ioc_list)
    assert report.tier == 2
    assert report.matches[0].entry == "lib/arm64-v8a/libtest.so"


def test_ioc_no_match_is_tier_1_with_the_honest_caveat(tmp_path) -> None:
    target = _apk_with_members(tmp_path / "app.apk")
    ioc_list = f"{hashlib.sha256(b'other').hexdigest()}\n"

    report = api.ioc_scan(target, ioc_list)
    assert report.tier == 1
    assert report.matches == ()
    assert "this list only" in report.reason


def test_ioc_empty_list_is_usage_error(tmp_path) -> None:
    target = _apk_with_members(tmp_path / "app.apk")
    with pytest.raises(api.UsageError):
        api.ioc_scan(target, "  \n# comment\n")
    with pytest.raises(api.UsageError):
        api.ioc_scan(target, "zz-not-a-hash\n")


def test_ioc_parse_list_accepts_all_three_algorithms() -> None:
    from heisenberg.core import ioc as core_ioc

    text = (
        f"{hashlib.md5(b'x').hexdigest()}\n"
        f"{hashlib.sha1(b'x').hexdigest()}\n"
        f"{hashlib.sha256(b'x').hexdigest()}\n"
        "garbage-line\n"
        "# comment\n"
    )
    indicators = core_ioc.parse_ioc_list(text)
    assert [i.alg for i in indicators] == ["md5", "sha1", "sha256"]
    assert indicators[0].label == ""


def test_ioc_scan_tool_runs_through_mcp_server(tmp_path) -> None:
    """The MCP ioc_scan tool is the same facade call (Deletion Law shape)."""
    from heisenberg.mcp import server as mcp_server

    target = _apk_with_members(tmp_path / "app.apk")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    answer = mcp_server.ioc_scan(str(target), [f"known-bad={digest}"])
    assert answer["tier"] == 4
    assert answer["matches"][0]["label"] == "known-bad"


# -- doctor reports the datasets ---------------------------------------------


def test_doctor_reports_dataset_states(tmp_path, monkeypatch) -> None:
    cache = tmp_path / "cache"
    monkeypatch.setenv("HEISENBERG_CACHE", str(cache))
    report = api.doctor()
    assert report.kev_entries is None
    assert report.vulnrichment_records is None

    cache.mkdir(parents=True, exist_ok=True)
    _write_snapshot(cache)
    report = api.doctor()
    assert report.kev_entries == 2
    assert report.kev_catalog_version == "2026.12-01"


# -- EPSS: import + lookup + enrichment (never the tier) ---------------------

EPSS_FEED = (
    "#model_version:vTEST,score_date:2026-12-24T12:00:00Z\n"
    "cve,epss,percentile\n"
    "CVE-2026-0001,0.96,0.99887\n"
    "CVE-2026-9999,0.00411,0.21111\n"
)


def test_epss_update_and_match(tmp_path, monkeypatch) -> None:
    import gzip as _gzip

    from heisenberg.core import epss as core_epss

    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))

    # gz bytes import (the shape the CLI hands the facade after a download)
    info = api.epss_update(_gzip.compress(EPSS_FEED.encode()), source="feed")
    assert info["entries"] == 2
    assert info["model_version"] == "vTEST"

    meta = api.epss_snapshot_info()
    assert meta["entries"] == 2

    score = api.epss_match("cve-2026-0001")  # case-insensitive
    assert score is not None
    assert score["epss"] == "0.96"
    assert score["percentile"] == "0.99887"
    assert api.epss_match("CVE-2026-5555") is None

    note = core_epss.enrichment_note(
        core_epss.EpssScore("CVE-2026-0001", "0.96", "0.99887")
    )
    assert "EPSS 0.960" in note
    assert "prioritisation" in note and "NOT proof" in note


def test_epss_update_rejects_garbage(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))
    with pytest.raises(api.HeisenbergError):
        api.epss_update("cve,epss\nno-data-rows\n", source="bad")


def test_epss_degrades_on_corrupt_and_truncated_gz(tmp_path, monkeypatch) -> None:
    """Release regression (0.3.1): corrupt cached/imported feed NEVER crashes.

    Before the fix, a .gz with garbage after the magic raised BadGzipFile
    through `epss update`, and a truncated stream raised EOFError through
    `epss_feed_text` - killing every scan with a cached-but-corrupt feed
    (reproduced live: scan stdout empty, CLI 'Aborted.').
    """
    import gzip as _gzip

    from heisenberg.core import epss as core_epss

    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))

    # 1. corrupt gz magic: import must fail STRUCTURED, never traceback.
    corrupt = b"\x1f\x8b" + b"\x00garbage" * 64
    assert core_epss.decompress(corrupt) == ""
    with pytest.raises(api.HeisenbergError):
        api.epss_update(corrupt, source="corrupt.gz")

    # 2. truncated stream: decompress -> empty, not EOFError.
    full = _gzip.compress(EPSS_FEED.encode())
    truncated = full[: len(full) // 2]
    assert core_epss.decompress(truncated) == ""

    # 3. a truncated feed in the cache: match + feed_text degrade honestly.
    cache = tmp_path / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "epss.csv.gz").write_bytes(truncated)
    (cache / "epss.meta.json").write_text(
        json.dumps({"entries": 2, "model_version": "vTEST", "score_date": "d"}), encoding="utf-8"
    )
    assert api.epss_feed_text() == ""
    assert api.epss_match("CVE-2026-0001") is None

    # 4. garbage WITHOUT gz magic is still plain text (0 rows, structured).
    with pytest.raises(api.HeisenbergError):
        api.epss_update(b"not,a,gzip,at,all", source="plain")


def test_epss_enrichment_joins_kev_on_cve_findings(
    tmp_path, monkeypatch, demo_bad_apk
) -> None:
    cache = tmp_path / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    _fake_grype_env(tmp_path, monkeypatch, cache)
    api.epss_update(EPSS_FEED, source="feed")

    result = api.scan(demo_bad_apk, options=ScanOptions(engine_timeout_s=94))
    cve = next(f for f in result.findings if "CVE-2026-0001" in (f.title or ""))
    limits = cve.limits or ""
    assert "EPSS 0.960 (percentile 0.999)" in limits
    assert "prioritisation, NOT proof" in limits
    assert "CISA KEV-listed" in limits, "KEV and EPSS join on the same finding"
    assert "rank remediation by the score" in (cve.remediation or "")
    assert cve.tier_contribution == 1, "EPSS is prioritisation, never tier evidence"

    plain = next(f for f in result.findings if "CVE-2026-9999" in (f.title or ""))
    assert "EPSS 0.004" in (plain.limits or "")
    assert "[CISA KEV]" not in plain.title


def test_epss_cli_fetch_local_file(tmp_path, monkeypatch) -> None:
    from heisenberg.cli import epss as cli_epss

    feed_file = tmp_path / "epss.csv"
    feed_file.write_text(EPSS_FEED, encoding="utf-8")
    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))

    raw = cli_epss._fetch_bytes(str(feed_file))
    assert b"CVE-2026-0001" in raw

    info = api.epss_update(raw, source=str(feed_file))
    assert info["entries"] == 2


def test_epss_mcp_tool_answers_with_caveat(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("HEISENBERG_CACHE", str(tmp_path / "cache"))
    api.epss_update(EPSS_FEED, source="feed")
    from heisenberg.mcp import server as mcp_server

    answer = mcp_server.epss_match("CVE-2026-0001")
    assert answer["epss"] == "0.96"
    assert "not proof" in answer["note"]

    missing = mcp_server.epss_match("CVE-2026-5555")
    assert missing["epss"] is None


def test_doctor_reports_epss_state(tmp_path, monkeypatch) -> None:
    cache = tmp_path / "cache"
    monkeypatch.setenv("HEISENBERG_CACHE", str(cache))
    report = api.doctor()
    assert report.epss_entries is None

    cache.mkdir(parents=True, exist_ok=True)
    api.epss_update(EPSS_FEED, source="feed")
    report = api.doctor()
    assert report.epss_entries == 2
    assert report.epss_model_version == "vTEST"
