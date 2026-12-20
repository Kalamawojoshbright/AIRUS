"""Local-only AIRUS prototype HTTP server."""

from __future__ import annotations

from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import time
from urllib.parse import urlsplit

from airus.ai import AIConfig, AIInference, AIProviderError
from airus.engine import (
    analyze_hybrid,
    analyze_message,
    build_scam_dna_v2,
    create_evidence_report,
    signature_similarity,
)
from airus.simulation import decoy_reply_ai, simulated_reply


ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"
MAX_BODY_BYTES = 24_576
RATE_WINDOW_SECONDS = 60
RATE_LIMIT = 60
_requests: dict[str, deque[float]] = defaultdict(deque)
_decoy_sessions: dict[str, dict[str, object]] = {}
_session_id_re = re.compile(r"[A-Za-z0-9_-]{16,128}")
_inference = None


def get_inference() -> AIInference:
    global _inference
    if _inference is None:
        try:
            _inference = AIInference()
        except (AIProviderError, ValueError):
            _inference = AIInference(AIConfig("none", "", "", None, 0.0, 0))
    return _inference

_STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
    "/favicon.ico": ("favicon.svg", "image/svg+xml"),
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
            inference = get_inference()
            self._send_json(
                200,
                {
                    "status": "ok",
                    "rule_analysis": "deterministic_rules",
                    "ai_status": "configured" if inference.is_enabled() else "not_configured",
                    "ai_provider": inference.config.provider if inference.is_enabled() else "none",
                    "model": inference.config.model if inference.is_enabled() else "none",
                },
            )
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
                result = analyze_hybrid(payload.get("message"), get_inference())
                self._send_json(200, result)
            elif path == "/api/decoy/start":
                if len(_decoy_sessions) >= 100:
                    raise ValueError("too many active demo sessions")
                session_id = secrets.token_urlsafe(24)
                _decoy_sessions[session_id] = {
                    "created": time.monotonic(),
                    "history": [],
                    "personality": "cautious_verification",
                }
                self._send_json(
                    200,
                    {
                        "session_id": session_id,
                        "personality": "cautious_verification",
                        "external_contact": "none",
                        "message": "Session started locally. This is a simulated demo.",
                    },
                )
            elif path == "/api/decoy/reply":
                session_id = payload.get("session_id")
                if not isinstance(session_id, str) or not _session_id_re.fullmatch(session_id):
                    raise ValueError("valid session_id is required")
                session = _decoy_sessions.get(session_id)
                if session is None:
                    raise ValueError("decoy session not found")
                if time.monotonic() - float(session["created"]) > 1_800:
                    del _decoy_sessions[session_id]
                    raise ValueError("decoy session expired")
                message = payload.get("message")
                history = session["history"]
                result = decoy_reply_ai(message, history, get_inference())
                history.append({"role": "user", "content": str(message)})
                history.append({"role": "assistant", "content": str(result["reply"])})
                session["history"] = history[-10:]
                result["session_id"] = session_id
                if result.get("end_session"):
                    del _decoy_sessions[session_id]
                self._send_json(200, result)
            elif path == "/api/decoy/end":
                session_id = payload.get("session_id")
                if isinstance(session_id, str):
                    _decoy_sessions.pop(session_id, None)
                self._send_json(200, {"ended": True, "external_contact": "none"})
            elif path == "/api/scam-dna/compare":
                left_features = payload.get("left_features")
                right_features = payload.get("right_features")
                if not isinstance(left_features, list) or not isinstance(right_features, list):
                    raise ValueError("left_features and right_features must be arrays")
                if len(left_features) > 50 or len(right_features) > 50:
                    raise ValueError("feature arrays exceed request limit")
                if any(not isinstance(item, str) or len(item) > 80 for item in left_features + right_features):
                    raise ValueError("feature names must be strings of at most 80 characters")
                left = build_scam_dna_v2(left_features)
                right = build_scam_dna_v2(right_features)
                self._send_json(
                    200,
                    {
                        "similarity": signature_similarity(left, right),
                        "left": left,
                        "right": right,
                        "contains_message_content": False,
                    },
                )
            elif path == "/api/evidence":
                message = payload.get("message")
                analysis = analyze_hybrid(message, get_inference())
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
