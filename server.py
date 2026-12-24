"""Local-only AIRUS prototype HTTP server."""

from __future__ import annotations

from collections import defaultdict, deque
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import threading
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
from airus.immunity import (
    ImmunityStore,
    SignatureError,
    extract_features,
    get_shared_signing_key,
    seed_synthetic_fixtures,
    simulate_three_node_network,
)
from airus.phone_guard import (
    APKInspectionError,
    MAX_APK_BYTES,
    build_sample_apk,
    inspect_apk,
    is_synthetic_sample,
    load_local_hash_database,
)
from airus.simulation import decoy_reply_ai, simulated_reply


ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "web"
MAX_BODY_BYTES = 24_576
RATE_WINDOW_SECONDS = 60
RATE_LIMIT = 60
_requests: dict[str, deque[float]] = defaultdict(deque)
_decoy_sessions: dict[str, dict[str, object]] = {}
_decoy_sessions_lock = threading.RLock()
_session_id_re = re.compile(r"[A-Za-z0-9_-]{16,128}")
_inference = None
_immunity_store = None

DECOY_SESSION_TTL_SECONDS = 1_800


def _prune_decoy_sessions() -> None:
    """Remove expired in-memory decoy sessions before enforcing the session cap."""
    now = time.monotonic()
    with _decoy_sessions_lock:
        expired = [
            session_id
            for session_id, session in _decoy_sessions.items()
            if now - float(session.get("created", 0)) > DECOY_SESSION_TTL_SECONDS
        ]
        for session_id in expired:
            _decoy_sessions.pop(session_id, None)



def get_inference() -> AIInference:
    global _inference
    if _inference is None:
        try:
            _inference = AIInference()
        except (AIProviderError, ValueError):
            _inference = AIInference(AIConfig("none", "", "", None, 0.0, 0))
    return _inference


def get_immunity_store() -> ImmunityStore:
    global _immunity_store
    if _immunity_store is None:
        data_dir = Path(os.environ.get("AIRUS_DATA_DIR", str(ROOT / "data")))
        data_dir.mkdir(parents=True, exist_ok=True)
        db_path = os.environ.get("AIRUS_IMMUNITY_DB", str(data_dir / "immunity.sqlite3"))
        _immunity_store = ImmunityStore(db_path)
        seed_synthetic_fixtures(_immunity_store)
    return _immunity_store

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
        store = get_immunity_store() if path.startswith("/api/immunity/") else None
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
        if path == "/api/immunity/overview" and store:
            signatures = store.list_signatures()
            self._send_json(
                200,
                {
                    "stats": store.stats(),
                    "signatures": [
                        {
                            "signature_id": item["signature_id"],
                            "category": item["category"],
                            "features": item["features"],
                            "verification_status": item["verification_status"],
                            "source_type": item["source_type"],
                            "expires_at": item["expires_at"],
                            "revoked": item["revoked"],
                            "serialized_bytes": item["serialized_bytes"],
                        }
                        for item in signatures
                    ],
                    "audit": store.audit_events(10),
                    "network_claim": "simulated_local_nodes_only",
                },
            )
            return
        if path == "/api/phone-guard/sample":
            sample = build_sample_apk()
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.android.package-archive")
            self.send_header("Content-Length", str(len(sample)))
            self.send_header("X-APK-Sample", "synthetic-not-installable")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(sample)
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
        _prune_decoy_sessions()
        if path == "/api/phone-guard/analyze":
            self._handle_apk_upload()
            return
        try:
            payload = self._read_json()
            if path == "/api/analyze":
                result = analyze_hybrid(payload.get("message"), get_inference())
                self._send_json(200, result)
            elif path == "/api/trap/engage":
                message = payload.get("message")
                analysis = analyze_message(message)
                extracted = extract_features(message)
                store = get_immunity_store()
                comparison = store.compare(extracted["features"])
                if comparison["result"] == "new_or_unknown" and extracted["features"]:
                    store.add_unverified_report(extracted["features"], extracted["category"])
                first_reply = decoy_reply_ai(message, [], get_inference())
                history = [
                    {"role": "user", "content": message},
                    {"role": "assistant", "content": str(first_reply["reply"])},
                ]
                with _decoy_sessions_lock:
                    if len(_decoy_sessions) >= 100:
                        raise ValueError("too many active demo sessions")
                    session_id = secrets.token_urlsafe(24)
                    _decoy_sessions[session_id] = {
                        "created": time.monotonic(),
                        "history": history[-10:],
                        "personality": "cautious_verification",
                    }
                self._send_json(
                    200,
                    {
                        "session_id": session_id,
                        "classification": analysis["classification"],
                        "findings": analysis["findings"],
                        "urls": analysis["urls"],
                        "scam_dna": analysis["scam_dna"],
                        "threat_intelligence": {
                            "comparison": comparison,
                            "source": "local_synthetic_fixtures_and_user_reports",
                            "authorship_claim": "pattern similarity does not establish common authorship",
                        },
                        "decoy": first_reply,
                        "external_contact": "none",
                        "persistent_message_storage": False,
                        "session_retention": "in_memory_until_end_or_30_minute_expiry",
                    },
                )
            elif path == "/api/decoy/start":
                with _decoy_sessions_lock:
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
                with _decoy_sessions_lock:
                    session = _decoy_sessions.get(session_id)
                    if session is None:
                        raise ValueError("decoy session not found")
                    if time.monotonic() - float(session["created"]) > DECOY_SESSION_TTL_SECONDS:
                        del _decoy_sessions[session_id]
                        raise ValueError("decoy session expired")
                    session_created = session["created"]
                    history = list(session["history"])
                message = payload.get("message")
                result = decoy_reply_ai(message, history, get_inference())
                analysis = analyze_message(message)
                extracted = extract_features(message)
                store = get_immunity_store()
                comparison = store.compare(extracted["features"])
                if comparison["result"] == "new_or_unknown" and extracted["features"]:
                    store.add_unverified_report(extracted["features"], extracted["category"])
                result["analysis"] = {
                    "classification": analysis["classification"],
                    "findings": analysis["findings"],
                    "urls": analysis["urls"],
                    "scam_dna": analysis["scam_dna"],
                }
                result["threat_intelligence"] = {
                    "comparison": comparison,
                    "source": "local_synthetic_fixtures_and_user_reports",
                    "authorship_claim": "pattern similarity does not establish common authorship",
                }
                with _decoy_sessions_lock:
                    current_session = _decoy_sessions.get(session_id)
                    if current_session is None or current_session.get("created") != session_created:
                        raise ValueError("decoy session ended during this request")
                    history.append({"role": "user", "content": str(message)})
                    history.append({"role": "assistant", "content": str(result["reply"])})
                    current_session["history"] = history[-10:]
                    if result.get("end_session"):
                        del _decoy_sessions[session_id]
                result["session_id"] = session_id
                self._send_json(200, result)
            elif path == "/api/decoy/end":
                session_id = payload.get("session_id")
                if isinstance(session_id, str):
                    with _decoy_sessions_lock:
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
            elif path == "/api/immunity/analyze":
                store = get_immunity_store()
                message = payload.get("message")
                analysis = analyze_message(message)
                extracted = extract_features(message)
                comparison = store.compare(extracted["features"])
                if comparison["result"] == "new_or_unknown":
                    store.add_unverified_report(extracted["features"], extracted["category"])
                self._send_json(
                    200,
                    {
                        "analysis_type": "local_deterministic_immunity",
                        "classification": analysis["classification"],
                        "findings": analysis["findings"],
                        "scam_dna_v1": analysis["scam_dna"],
                        "scam_dna": extracted["fingerprint"],
                        "pattern": extracted,
                        "comparison": comparison,
                        "threat_evolution": {
                            "status": comparison["result"],
                            "similarity": comparison["similarity"],
                            "matching_features": comparison["matching_features"],
                            "differing_features": {
                                "incoming_only": comparison["incoming_only_features"],
                                "signature_only": comparison["signature_only_features"],
                            },
                            "authorship_claim": "similarity does not establish common authorship",
                        },
                        "intelligence_source": "local_synthetic_fixtures_and_user_reports",
                    },
                )
            elif path == "/api/immunity/simulate":
                store = get_immunity_store()
                message = payload.get("message")
                if not isinstance(message, str) or not message.strip() or len(message) > 5_000:
                    raise ValueError("message must be a non-empty string of at most 5000 characters")
                result = simulate_three_node_network(message)
                store.record_network_simulation(result["nodes_received"], result["nodes_total"])
                self._send_json(200, result)
            elif path == "/api/immunity/export":
                store = get_immunity_store()
                signing_key = get_shared_signing_key(os.environ.get("AIRUS_IMMUNITY_SIGNING_KEY"))
                signature_id = payload.get("signature_id")
                if not isinstance(signature_id, str) or len(signature_id) > 64:
                    raise ValueError("valid signature_id is required")
                encoded = store.export_signature(signature_id, signing_key)
                self._send_json(
                    200,
                    {
                        "format": "airus-immunity-signature",
                        "signature_id": signature_id,
                        "payload_base64": base64.b64encode(encoded).decode("ascii"),
                        "serialized_bytes": len(encoded),
                    },
                )
            elif path == "/api/immunity/import":
                store = get_immunity_store()
                signing_key = get_shared_signing_key(os.environ.get("AIRUS_IMMUNITY_SIGNING_KEY"))
                encoded_text = payload.get("payload_base64")
                if not isinstance(encoded_text, str) or len(encoded_text) > 11_000:
                    raise ValueError("payload_base64 is required and must be at most 11000 characters")
                try:
                    encoded = base64.b64decode(encoded_text, validate=True)
                except (ValueError, base64.binascii.Error) as exc:
                    raise ValueError("payload_base64 is malformed") from exc
                signature, inserted = store.import_signature(encoded, signing_key)
                self._send_json(
                    200,
                    {
                        "imported": inserted,
                        "duplicate": not inserted,
                        "signature_id": signature["signature_id"],
                        "verification_status": signature["verification_status"],
                        "shared_message_content": False,
                    },
                )
            elif path == "/api/immunity/revoke":
                store = get_immunity_store()
                signature_id = payload.get("signature_id")
                reason = payload.get("reason")
                if not isinstance(signature_id, str):
                    raise ValueError("signature_id is required")
                revoked = store.revoke(signature_id, reason)
                self._send_json(200, {"revoked": revoked, "signature_id": signature_id})
            elif path == "/api/evidence":
                message = payload.get("message")
                analysis = analyze_hybrid(message, get_inference())
                self._send_json(200, create_evidence_report(message, analysis))
            else:
                self._send_json(404, {"error": "not found"})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})

    def _handle_apk_upload(self) -> None:
        content_type = self.headers.get_content_type()
        if content_type not in {"application/vnd.android.package-archive", "application/octet-stream"}:
            self._send_json(415, {"error": "upload must use application/vnd.android.package-archive or application/octet-stream"})
            return
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length or "0")
        except ValueError:
            self._send_json(400, {"error": "invalid Content-Length"})
            return
        if length < 1 or length > MAX_APK_BYTES:
            self._send_json(413, {"error": "APK must be between 1 byte and 50 MiB"})
            return
        try:
            data = self.rfile.read(length)
            if len(data) != length:
                raise APKInspectionError("incomplete upload")
            filename = self.headers.get("X-APK-Filename", "upload.apk")
            hash_path = os.environ.get(
                "AIRUS_APK_HASH_DB",
                str(ROOT / "airus" / "known_apk_hashes.json"),
            )
            known_hashes = load_local_hash_database(hash_path) if Path(hash_path).exists() else {}
            report = inspect_apk(
                data,
                filename,
                known_hashes,
                sample_fixture=is_synthetic_sample(data),
            )
            self._send_json(200, report)
        except APKInspectionError as exc:
            self._send_json(400, {"error": str(exc), "execution": "not_executed"})
        except (OSError, ValueError, json.JSONDecodeError):
            self._send_json(500, {"error": "APK inspection could not be completed safely"})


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
