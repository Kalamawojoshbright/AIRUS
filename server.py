"""Local-only AIRUS prototype HTTP server."""

from __future__ import annotations

from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import time
from urllib.parse import urlsplit

from airus.engine import analyze_message, create_evidence_report
from airus.simulation import simulated_reply


ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"
MAX_BODY_BYTES = 24_576
RATE_WINDOW_SECONDS = 60
RATE_LIMIT = 60
_requests: dict[str, deque[float]] = defaultdict(deque)

_STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


class AirusHandler(BaseHTTPRequestHandler):
    server_version = "AIRUSPrototype/0.1"

    def log_message(self, format: str, *args: object) -> None:
        # Avoid writing submitted message contents to access logs.
        super().log_message(format, *args)

    def _headers(self, content_type: str, length: int) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        )
        self.end_headers()

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _limited(self) -> bool:
        now = time.monotonic()
        client = self.client_address[0]
        recent = _requests[client]
        while recent and recent[0] <= now - RATE_WINDOW_SECONDS:
            recent.popleft()
        if len(recent) >= RATE_LIMIT:
            self._send_json(429, {"error": "rate limit exceeded; try again shortly"})
            return True
        recent.append(now)
        return False

    def _read_json(self) -> dict[str, object]:
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Content-Type must be application/json")
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            raise ValueError("Content-Length is required")
        try:
            length = int(raw_length)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if length < 1 or length > MAX_BODY_BYTES:
            raise ValueError(f"request body must be between 1 and {MAX_BODY_BYTES} bytes")
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
            raise ValueError("request body must be valid JSON") from exc
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        return payload

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/api/health":
            self._send_json(200, {"status": "ok", "analysis": "deterministic_rules"})
            return
        entry = _STATIC_FILES.get(path)
        if entry is None:
            self._send_json(404, {"error": "not found"})
            return
        filename, content_type = entry
        body = (WEB_ROOT / filename).read_bytes()
        self._headers(content_type, len(body))
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self._limited():
            return
        path = urlsplit(self.path).path
        try:
            payload = self._read_json()
            if path == "/api/analyze":
                result = analyze_message(payload.get("message"))
                self._send_json(200, result)
            elif path == "/api/decoy/reply":
                self._send_json(200, simulated_reply(payload.get("message")))
            elif path == "/api/evidence":
                message = payload.get("message")
                analysis = analyze_message(message)
                self._send_json(200, create_evidence_report(message, analysis))
            else:
                self._send_json(404, {"error": "not found"})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})


def main() -> None:
    host = os.environ.get("AIRUS_HOST", "127.0.0.1")
    port = int(os.environ.get("AIRUS_PORT", "8000"))
    server = ThreadingHTTPServer((host, port), AirusHandler)
    print(f"AIRUS prototype listening at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping AIRUS prototype.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
