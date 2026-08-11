"""HEISENBERG web adapter (web/server.py) - L4c, stdlib http.server only.

The third adapter over the same facade: every route calls ``api.*`` and
serialises through the canonical renderer, so the JSON the browser gets
for a scan is the BYTE-IDENTICAL text ``heisenberg scan --format json``
prints (Equivalence Law, enforced by tests/test_web.py).

Routes:

    GET  /                     the offline single-file UI
    GET  /health               {ok, version, engines}
    GET  /api/doctor           engine presence/licences (api.doctor)
    GET  /api/runs             recent cached scans (api.recent_runs)
    GET  /api/evidence?id=...  paged evidence detail (api.evidence)
    GET  /report?sha=...       the standalone HTML report for a cached scan
    POST /api/scan             multipart upload -> api.scan -> canonical JSON

Security posture: binds 127.0.0.1 by default (use --host to expose
deliberately), upload size capped, multipart parsed from a temp file
(never whole-body-in-RAM), filenames sanitised, and NO filesystem route
serves anything outside these fixed endpoints.
"""

from __future__ import annotations

import json
import shutil
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from heisenberg import api
from heisenberg.models.options import ScanOptions
from heisenberg.report import html as html_renderer
from heisenberg.report import jsonr
from heisenberg.web import multipart
from heisenberg.web import ui as web_ui

DEFAULT_MAX_UPLOAD_MB = 512
_ALLOWED_OPTIONS_FIELDS = (
    "offline",
    "fail_on",
    "min_tier",
    "masvs_group",
    "engine_timeout_s",
    "capabilities",
)


class HeisenbergWebError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _build_server(host: str, port: int, max_upload_bytes: int) -> ThreadingHTTPServer:
    uploads = api.cache_root() / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)
    cap = max_upload_bytes

    class Handler(_Handler):
        max_upload_bytes = cap
        uploads_dir = uploads

    return ThreadingHTTPServer((host, port), Handler)


class _Handler(BaseHTTPRequestHandler):
    server_version = "heisenberg-web"
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_MB * 1024 * 1024
    uploads_dir: Path = Path()

    # -- helpers -----------------------------------------------------------
    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: object) -> None:
        if isinstance(payload, dict):
            text = json.dumps(payload, indent=2, ensure_ascii=False)
        elif isinstance(payload, str):
            text = payload
        else:
            text = jsonr.render_dataclass(payload)
        self._send(status, (text + "\n").encode("utf-8"), "application/json; charset=utf-8")

    def _send_error_json(self, status: int, code: str, message: str) -> None:
        body = json.dumps({"error": {"code": code, "message": message}}, indent=2) + "\n"
        self._send(status, body.encode("utf-8"), "application/json; charset=utf-8")

    def _send_html(self, body: str, status: int = 200) -> None:
        self._send(status, body.encode("utf-8"), "text/html; charset=utf-8")

    # -- routing -----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - http.server API
        try:
            parsed = urlparse(self.path)
            route = parsed.path.rstrip("/") or "/"
            if route == "/":
                self._send_html(web_ui.render())
            elif route == "/health":
                doctor = api.doctor()
                available = sum(1 for e in doctor.engines if e.available)
                self._send_json(200, {
                    "ok": True,
                    "version": doctor.heisenberg_version,
                    "engines": f"{available}/{len(doctor.engines)}",
                })
            elif route == "/api/doctor":
                self._send_json(200, api.doctor())
            elif route == "/api/runs":
                self._send_json(200, {"runs": api.recent_runs()})
            elif route == "/api/evidence":
                self._api_evidence(parse_qs(parsed.query))
            elif route == "/report":
                self._report(parse_qs(parsed.query))
            else:
                self._send_error_json(404, "not_found", f"unknown route: {route}")
        except Exception as exc:  # noqa: BLE001 - one error response, never a crash
            self._send_error_json(500, "internal", f"server error: {exc}")

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        try:
            route = urlparse(self.path).path.rstrip("/")
            if route != "/api/scan":
                self._send_error_json(404, "not_found", f"unknown route: {route}")
                return
            self._api_scan()
        except HeisenbergWebError as exc:
            self._send_error_json(exc.status, exc.code, exc.message)
        except multipart.PayloadTooLarge as exc:
            self._send_error_json(413, "too_large", str(exc))
        except multipart.MultipartError as exc:
            self._send_error_json(400, "bad_multipart", str(exc))
        except Exception as exc:  # noqa: BLE001
            self._send_error_json(500, "internal", f"server error: {exc}")

    # -- route implementations ---------------------------------------------
    def _api_evidence(self, query: dict[str, list[str]]) -> None:
        evidence_id = (query.get("id") or [""])[0]
        if not evidence_id:
            self._send_error_json(400, "missing_id", "query parameter id= is required")
            return
        payload = api.evidence(evidence_id, root=api.cache_root())
        self._send_json(200, payload)

    def _report(self, query: dict[str, list[str]]) -> None:
        sha = (query.get("sha") or [""])[0]
        if not sha:
            self._send_error_json(400, "missing_sha", "query parameter sha= is required")
            return
        for run in api.recent_runs(limit=100):
            if run.get("sha256") == sha and run.get("workspace"):
                result_json = Path(str(run["workspace"])) / "result.json"
                if result_json.is_file():
                    try:
                        result = jsonr.scan_result_from_json(
                            result_json.read_text(encoding="utf-8")
                        )
                    except (OSError, ValueError) as exc:
                        self._send_error_json(500, "hydrate", f"cached result unreadable: {exc}")
                        return
                    self._send_html(html_renderer.render(result))
                    return
        self._send_error_json(404, "unknown_sha", f"no cached scan for sha256 {sha!r}")

    def _api_scan(self) -> None:
        declared = int(self.headers.get("Content-Length") or 0)
        if declared > self.max_upload_bytes:
            self._send_error_json(
                413, "too_large", f"body above the {self.max_upload_bytes} byte cap"
            )
            self._drain(declared)
            return
        content_type = self.headers.get("Content-Type") or ""
        if "multipart/form-data" not in content_type:
            self._send_error_json(
                400, "bad_content_type", "POST /api/scan expects multipart/form-data"
            )
            self._drain(declared)
            return

        session = uuid.uuid4().hex[:12]
        tmp_dir = self.uploads_dir / f"req-{session}"
        try:
            parts = multipart.parse(
                self.rfile, content_type, self.max_upload_bytes, tmp_dir, length=declared
            )
        except Exception:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            raise

        file_part = next((p for p in parts if p.name == "file" and p.size > 0), None)
        options_part = next((p for p in parts if p.name == "options"), None)
        if file_part is None:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            self._send_error_json(400, "missing_file", "multipart part 'file' is required")
            return

        # Read the options BEFORE moving/cleaning any temp files.
        options = _scan_options_from_part(options_part)

        filename = multipart.sanitize_filename(file_part.filename)
        target_dir = self.uploads_dir / "packages"
        target_dir.mkdir(parents=True, exist_ok=True)
        target = target_dir / f"{session}-{filename}"
        try:
            shutil.move(str(file_part.payload_path), str(target))
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        try:
            result = api.scan(target, options=options)
        except api.HeisenbergError as exc:
            self._send_error_json(400, exc.code, exc.message)
            return

        # THE equivalence point: byte-identical to `heisenberg scan --format json`.
        body = (jsonr.render(result) + "\n").encode("utf-8")
        self._send(200, body, "application/json; charset=utf-8")

    def _drain(self, declared: int, cap: int = 96 * 1024 * 1024) -> None:
        """Consume an already-rejected body (bounded) so the client can
        finish sending and actually READ the structured error response."""
        remaining = min(declared, cap)
        try:
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            pass
        self.close_connection = True

    def log_message(self, fmt: str, *args) -> None:  # keep default stderr logging
        super().log_message(fmt, *args)


def _scan_options_from_part(part) -> ScanOptions:
    """Optional 'options' part: a JSON subset of ScanOptions (validated)."""
    if part is None:
        return ScanOptions()
    try:
        data = json.loads(part.payload_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise HeisenbergWebError(400, "bad_options", "options part is not valid JSON") from None
    if not isinstance(data, dict):
        raise HeisenbergWebError(400, "bad_options", "options must be a JSON object")
    unknown = set(data) - set(_ALLOWED_OPTIONS_FIELDS)
    if unknown:
        raise HeisenbergWebError(
            400, "bad_options", f"unknown option fields: {', '.join(sorted(unknown))}"
        )
    kwargs = dict(data)
    if "capabilities" in data:
        caps = data["capabilities"]
        if not isinstance(caps, list) or not all(isinstance(c, str) for c in caps):
            raise HeisenbergWebError(400, "bad_options", "capabilities must be a list of strings")
        kwargs["capabilities"] = frozenset(caps) or None
    try:
        return ScanOptions(**kwargs)
    except TypeError as exc:
        raise HeisenbergWebError(400, "bad_options", f"invalid options: {exc}") from exc


def serve(host: str, port: int, max_upload_mb: int = DEFAULT_MAX_UPLOAD_MB) -> None:
    """Serve until interrupted. CLI entry - blocks the calling thread."""
    server = _build_server(host, port, max_upload_mb * 1024 * 1024)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


__all__ = ["DEFAULT_MAX_UPLOAD_MB", "serve"]
