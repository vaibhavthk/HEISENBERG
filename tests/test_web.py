"""Web adapter laws (tests/test_web.py).

Laws enforced here:

1. EQUIVALENCE - POST /api/scan returns the byte-identical JSON the CLI
   prints (same facade, same renderer);
2. REDACTION - no secret plaintext in any web response (upload with the
   trufflehog-shaped secret would never cross the boundary);
3. BOUNDED UPLOAD - oversize is a 413 structured error, never an OOM;
4. NO TRAVERSAL - unknown routes are structured 404s; report lookup only
   accepts known shas;
5. LAYERING - heisenberg.web imports api/models/report only (asserted by
   tests/test_layers.py's dependency matrix).
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from heisenberg.models.options import ScanOptions
from heisenberg.report import jsonr
from heisenberg.web import server as web_server


@pytest.fixture()
def web(tmp_path):
    """A running web server on an ephemeral port with a fresh cache."""
    import os
    import tempfile

    old_cache = os.environ.get("HEISENBERG_CACHE")
    cache = tempfile.mkdtemp(prefix="hb-web-test-")
    os.environ["HEISENBERG_CACHE"] = cache
    srv = web_server._build_server("127.0.0.1", 0, 8 * 1024 * 1024)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    try:
        yield base
    finally:
        srv.shutdown()
        srv.server_close()
        if old_cache is None:
            os.environ.pop("HEISENBERG_CACHE", None)
        else:
            os.environ["HEISENBERG_CACHE"] = old_cache


def _post_scan(base: str, path, filename: str = "demo-bad.apk") -> tuple[int, str]:
    payload = path.read_bytes()
    boundary = "----heisenberg-test-boundary"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
        f"filename=\"{filename}\"\r\n"
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + payload + f"\r\n--{boundary}--\r\n".encode()
    request = urllib.request.Request(
        base + "/api/scan",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def test_scan_response_is_byte_identical_to_cli_json(web, demo_bad_apk) -> None:
    status, text = _post_scan(web, demo_bad_apk)
    assert status == 200
    result = json.loads(text)

    from heisenberg import api

    direct = jsonr.render(api.scan(demo_bad_apk, options=ScanOptions()))
    assert direct == text.rstrip("\n"), (
        "the web adapter must return the EXACT bytes the CLI prints"
    )
    assert result["schema_version"] == 1
    assert isinstance(result["tier"], int)


def test_redaction_law_through_the_web_boundary(web, demo_bad_apk) -> None:
    from heisenberg.core import secrets as core_secrets

    status, text = _post_scan(web, demo_bad_apk)
    assert status == 200
    result = json.loads(text)
    # every real secret the in-process scan found must be masked in the response
    for secret in result.get("secrets", []):
        assert secret["preview"] and len(secret["preview"]) < 40, "previews are masked only"
    # none of the known secret patterns' raw values may appear
    for _t, _title, _sev, pattern in core_secrets._PATTERNS:

        for match in pattern.finditer(text):
            pytest.fail(f"plaintext secret leaked through the web boundary: {match.group(0)!r}"[:80])


def test_upload_cap_is_a_structured_413(web) -> None:
    boundary = "----hb-cap"
    filler = b"A" * (9 * 1024 * 1024)  # cap is 8 MiB
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
        f"filename=\"huge.apk\"\r\n\r\n"
    ).encode() + filler + f"\r\n--{boundary}--\r\n".encode()
    request = urllib.request.Request(
        web + "/api/scan",
        data=body,
        headers={
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Content-Length": str(len(body)),
        },
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        urllib.request.urlopen(request, timeout=30)
    assert excinfo.value.code == 413
    error = json.loads(excinfo.value.read().decode("utf-8"))
    assert error["error"]["code"] == "too_large"


def test_unknown_routes_and_bad_content_types_are_structured(web) -> None:
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        urllib.request.urlopen(web + "/etc/passwd", timeout=10)
    assert excinfo.value.code == 404
    error = json.loads(excinfo.value.read().decode("utf-8"))
    assert error["error"]["code"] == "not_found"

    request = urllib.request.Request(
        web + "/api/scan", data=b"raw body", method="POST",
        headers={"Content-Type": "application/json"},
    )
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        urllib.request.urlopen(request, timeout=10)
    assert excinfo.value.code == 400
    error = json.loads(excinfo.value.read().decode("utf-8"))
    assert error["error"]["code"] == "bad_content_type"


def test_missing_file_part_is_a_400(web) -> None:
    boundary = "----hb-nofile"
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"notfile\"\r\n\r\n"
        f"x\r\n--{boundary}--\r\n"
    ).encode()
    request = urllib.request.Request(
        web + "/api/scan",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        urllib.request.urlopen(request, timeout=10)
    assert excinfo.value.code == 400
    error = json.loads(excinfo.value.read().decode("utf-8"))
    assert error["error"]["code"] == "missing_file"


def test_ui_doctor_runs_evidence_report_round_trip(web, demo_bad_apk) -> None:
    status, text = _post_scan(web, demo_bad_apk)
    assert status == 200
    result = json.loads(text)

    with urllib.request.urlopen(web + "/", timeout=10) as response:
        page = response.read().decode("utf-8")
        assert "HEISENBERG" in page
        assert "Drop an APK here" in page
        assert "cdn" not in page.lower() and "http://" not in page, "offline UI: no external references"

    with urllib.request.urlopen(web + "/api/doctor", timeout=10) as response:
        doctor = json.loads(response.read().decode("utf-8"))
        assert doctor["heisenberg_version"]
        assert len(doctor["engines"]) >= 11

    with urllib.request.urlopen(web + "/api/runs", timeout=10) as response:
        runs = json.loads(response.read().decode("utf-8"))["runs"]
        assert runs and runs[0]["sha256"] == result["sha256"]

    evidence_id = result["evidence_chains"][0]["evidence_id"]
    with urllib.request.urlopen(
        web + f"/api/evidence?id={evidence_id}", timeout=10
    ) as response:
        evidence = json.loads(response.read().decode("utf-8"))
        assert evidence["found"]

    with urllib.request.urlopen(
        web + f"/report?sha={result['sha256']}", timeout=10
    ) as response:
        report = response.read().decode("utf-8")
        assert response.headers.get_content_type() == "text/html"
        assert "HEISENBERG" in report

    # unknown sha -> structured 404, never a file guess
    with pytest.raises(urllib.error.HTTPError) as excinfo:
        urllib.request.urlopen(web + "/report?sha=deadbeef", timeout=10)
    assert excinfo.value.code == 404


def test_options_part_selects_capabilities(web, demo_bad_apk) -> None:
    payload = demo_bad_apk.read_bytes()
    boundary = "----hb-opts"
    head = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
        f"filename=\"demo-bad.apk\"\r\n\r\n"
    ).encode()
    options_part = (
        f"\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"options\"\r\n\r\n"
        + json.dumps({"masvs_group": "CRYPTO"}) + f"\r\n--{boundary}--\r\n"
    ).encode()
    body = head + payload + options_part
    request = urllib.request.Request(
        web + "/api/scan",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        result = json.loads(response.read().decode("utf-8"))
    assert result["masvs"]["group"] == "CRYPTO"


def test_web_ui_contains_no_llm_references(web) -> None:
    with urllib.request.urlopen(web + "/", timeout=10) as response:
        page = response.read().decode("utf-8")
    for banned in ("openai", "anthropic", "litellm", "mistralai", "cohere", "ollama"):
        assert banned not in page.lower(), f"the scanner stays LLM-free: {banned}"
