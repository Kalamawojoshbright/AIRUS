"""Local privacy-preserving Scam DNA signatures and simulated network exchange."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
from typing import Any
from urllib.parse import urlsplit


SCHEMA_VERSION = 3
MAX_SIGNATURE_BYTES = 8_192
MAX_FEATURES = 12
SIMULATED_NODES = 3

FEATURES = {
    "urgency_pressure": "Urgency or time pressure",
    "financial_impersonation": "Financial-service impersonation",
    "payment_manipulation": "Payment or fee instruction",
    "credential_seeking": "Credential or verification-code request",
    "suspicious_http_link": "Non-HTTPS link",
    "shortened_link": "URL-shortener indicator",
    "account_threat": "Threat of account restriction",
    "reward_bait": "Prize or reward persuasion",
    "threat_coercion": "Threat or coercive language",
    "userinfo_link": "URL embeds user information",
}
SOURCES = {"synthetic_test", "analyst_reviewed", "trusted_feed"}
STATUSES = {"verified_test", "verified_signed", "verified_reviewed", "unverified"}
CHANGE_REASONS = {
    "false_positive", "expired", "compromised_key", "analyst_review",
    "metadata_correction", "operator_revocation",
}
FEATURE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("urgency_pressure", re.compile(r"\b(?:urgent|immediately|right now|within\s+\d+\s*(?:minutes?|hours?)|act now|expires? in)\b", re.I)),
    ("financial_impersonation", re.compile(r"\b(?:mobile money|mtn|airtel money|bank|customer care|payment service|wallet provider)\b", re.I)),
    ("payment_manipulation", re.compile(r"\b(?:send|pay|transfer|deposit|reactivation fee|processing fee|cash out)\b.{0,70}\b(?:money|cash|shillings|ugx|fee|account|wallet)\b|\b(?:fee|payment)\b.{0,40}\b(?:unlock|release|restore|claim)\b", re.I)),
    ("credential_seeking", re.compile(r"\b(?:pin|otp|one[- ]time password|verification code|security code|password)\b", re.I)),
    ("account_threat", re.compile(r"\b(?:account|wallet|service)\b.{0,50}\b(?:blocked|suspended|locked|closed|restricted)\b|\b(?:blocked|suspended|locked)\b.{0,40}\b(?:account|wallet)\b", re.I)),
    ("reward_bait", re.compile(r"\b(?:won|winner|prize|reward|free gift|claim your|bonus)\b", re.I)),
    ("threat_coercion", re.compile(r"\b(?:police|arrest|prosecution|legal action|final warning|lose access)\b", re.I)),
)


class SignatureError(ValueError):
    """An invalid, unsafe, or unsupported signature operation."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def extract_features(text: object) -> dict[str, Any]:
    if not isinstance(text, str) or not text.strip():
        raise SignatureError("message must be a non-empty string")
    if len(text) > 5_000:
        raise SignatureError("message exceeds 5000 characters")

    features = {name for name, pattern in FEATURE_PATTERNS if pattern.search(text)}
    for raw_url in re.findall(r"https?://[^\s<>'\"]+", text, re.I):
        candidate = raw_url.rstrip(".,;:!?)]}")
        try:
            parsed = urlsplit(candidate)
            host = (parsed.hostname or "").lower()
        except ValueError:
            parsed, host = None, ""
        if parsed is None or parsed.scheme != "https" or not host:
            features.add("suspicious_http_link")
        if host in {"bit.ly", "tinyurl.com", "t.co", "shorturl.at"}:
            features.add("shortened_link")
        if parsed is not None and "@" in parsed.netloc:
            features.add("userinfo_link")

    ordered = sorted(features)
    if "financial_impersonation" in features and (
        "credential_seeking" in features or "payment_manipulation" in features
    ):
        category = "financial_impersonation"
    elif "credential_seeking" in features:
        category = "credential_phishing"
    elif "reward_bait" in features:
        category = "reward_scam"
    elif "payment_manipulation" in features:
        category = "payment_scam"
    elif "suspicious_http_link" in features or "shortened_link" in features:
        category = "suspicious_link"
    elif "threat_coercion" in features:
        category = "coercive_scam"
    else:
        category = "social_engineering"

    return {
        "features": ordered,
        "category": category,
        "evidence_level": "pattern_only" if len(ordered) >= 2 else "insufficient",
        "explanations": [FEATURES[item] for item in ordered],
        "fingerprint": _pattern_fingerprint(category, ordered),
        "contains_message_content": False,
    }


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _signature_id(category: str, features: list[str], version: int = SCHEMA_VERSION) -> str:
    raw = _canonical({"schema_version": version, "category": category, "features": sorted(set(features))})
    return "dna3_" + hashlib.sha256(raw).hexdigest()[:32]


def _pattern_fingerprint(category: str, features: list[str]) -> dict[str, Any]:
    signature_id = _signature_id(category, features)
    encoded = _canonical({
        "schema_version": SCHEMA_VERSION,
        "signature_id": signature_id,
        "category": category,
        "features": features,
    })
    return {
        "schema_version": SCHEMA_VERSION,
        "signature_id": signature_id,
        "category": category,
        "features": features,
        "serialized_bytes": len(encoded),
        "contains_message_content": False,
    }


def build_signature(
    features: list[str],
    category: str,
    source_type: str = "synthetic_test",
    verification_status: str = "verified_test",
    related_signatures: list[str] | None = None,
    expires_at: str | None = None,
) -> dict[str, Any]:
    if not isinstance(features, list) or not 1 <= len(features) <= MAX_FEATURES:
        raise SignatureError("signature must contain 1 to 12 features")
    if any(not isinstance(item, str) or item not in FEATURES for item in features):
        raise SignatureError("signature contains unsupported features")
    normalized = sorted(set(features))
    if not normalized:
        raise SignatureError("signature has no structural features")
    categories = {
        "financial_impersonation", "credential_phishing", "reward_scam",
        "payment_scam", "suspicious_link", "coercive_scam", "social_engineering",
    }
    if not isinstance(category, str) or category not in categories:
        raise SignatureError("unsupported signature category")
    if not isinstance(source_type, str) or source_type not in SOURCES:
        raise SignatureError("unsupported source type")
    if not isinstance(verification_status, str) or verification_status not in STATUSES - {"unverified"}:
        raise SignatureError("unsupported verification status")
    if not isinstance(related_signatures, (list, type(None))):
        raise SignatureError("related_signatures must be an array")
    if any(not isinstance(item, str) or not re.fullmatch(r"dna3_[a-f0-9]{32}", item) for item in (related_signatures or [])):
        raise SignatureError("invalid related-signature reference")
    if expires_at is not None:
        expires_at = _iso(_validate_time(expires_at, "expires_at"))
    now = _iso(_utc_now())
    signature = {
        "signature_id": _signature_id(category, normalized),
        "schema_version": SCHEMA_VERSION,
        "category": category,
        "features": normalized,
        "created_at": now,
        "updated_at": now,
        "evidence_level": "pattern_only",
        "verification_status": verification_status,
        "source_type": source_type,
        "related_signatures": sorted(set(related_signatures or []))[:10],
        "expires_at": expires_at or _iso(_utc_now() + timedelta(days=90)),
        "revoked": False,
        "change_reason": "created_from_structural_features",
        "contains_message_content": False,
        "serialized_bytes": 0,
    }
    signature["serialized_bytes"] = len(_canonical({
        key: value for key, value in signature.items() if key != "serialized_bytes"
    }))
    return signature


def compare_features(incoming: list[str], candidate: list[str]) -> dict[str, Any]:
    for values in (incoming, candidate):
        if not isinstance(values, list) or len(values) > MAX_FEATURES:
            raise SignatureError("invalid feature comparison input")
        if any(not isinstance(item, str) or item not in FEATURES for item in values):
            raise SignatureError("feature comparison contains unsupported indicators")
    left = set(incoming)
    right = set(candidate)
    union = left | right
    similarity = len(left & right) / len(union) if union else 0.0
    shared = sorted(left & right)
    missing = sorted(left - right)
    candidate_only = sorted(right - left)
    if len(left) < 2:
        result = "insufficient_evidence"
    elif left == right:
        result = "exact_match"
    elif len(left) >= 2 and len(shared) >= 2 and similarity >= 0.5:
        result = "similar_pattern"
    else:
        result = "new_or_unknown"
    return {
        "result": result,
        "similarity": round(similarity, 4),
        "matching_features": shared,
        "incoming_only_features": missing,
        "signature_only_features": candidate_only,
    }


def _validate_time(value: object, field: str) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise SignatureError(f"invalid {field}")
    try:
        result = datetime.fromisoformat(value)
    except ValueError as exc:
        raise SignatureError(f"invalid {field}") from exc
    if result.tzinfo is None:
        raise SignatureError(f"{field} must include a timezone")
    return result.astimezone(timezone.utc)


class ImmunityStore:
    """SQLite signature/report store. Raw messages are never passed to storage."""

    def __init__(self, path: str = ":memory:") -> None:
        self.connection = sqlite3.connect(path, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.connection:
            self.connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS signatures (
                    signature_id TEXT PRIMARY KEY,
                    schema_version INTEGER NOT NULL,
                    category TEXT NOT NULL,
                    features_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    evidence_level TEXT NOT NULL,
                    verification_status TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    related_json TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked_at TEXT,
                    change_reason TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS unverified_reports (
                    report_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    category TEXT NOT NULL,
                    features_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    source_type TEXT NOT NULL DEFAULT 'user_report'
                );
                CREATE TABLE IF NOT EXISTS audit_log (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    signature_id TEXT,
                    created_at TEXT NOT NULL,
                    detail TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS detection_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    result TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def close(self) -> None:
        self.connection.close()

    def _audit(self, action: str, signature_id: str | None, detail: str) -> None:
        self.connection.execute(
            "INSERT INTO audit_log(action, signature_id, created_at, detail) VALUES(?,?,?,?)",
            (action, signature_id, _iso(_utc_now()), detail[:120]),
        )

    def insert_signature(self, signature: dict[str, Any]) -> tuple[dict[str, Any], bool]:
        clean = build_signature(
            signature.get("features"),
            signature.get("category"),
            signature.get("source_type", "synthetic_test"),
            signature.get("verification_status", "verified_test"),
            signature.get("related_signatures", []),
            signature.get("expires_at"),
        )
        for field in ("created_at", "updated_at"):
            if field in signature:
                clean[field] = _iso(_validate_time(signature[field], field))
        if signature.get("signature_id") not in (None, clean["signature_id"]):
            raise SignatureError("signature ID does not match normalized features")
        with self.lock, self.connection:
            existing = self.connection.execute(
                "SELECT * FROM signatures WHERE signature_id=?", (clean["signature_id"],)
            ).fetchone()
            if existing:
                self._audit("duplicate", clean["signature_id"], "duplicate_signature_rejected")
                return self._row_signature(existing), False
            self.connection.execute(
                """INSERT INTO signatures VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    clean["signature_id"], SCHEMA_VERSION, clean["category"],
                    json.dumps(clean["features"], separators=(",", ":")),
                    clean["created_at"], clean["updated_at"], clean["evidence_level"],
                    clean["verification_status"], clean["source_type"],
                    json.dumps(clean["related_signatures"], separators=(",", ":")),
                    clean["expires_at"], None, clean["change_reason"],
                ),
            )
            self._audit("created", clean["signature_id"], clean["change_reason"])
            return clean, True

    def add_unverified_report(self, features: list[str], category: str) -> None:
        allowed_categories = {
            "financial_impersonation", "credential_phishing", "reward_scam",
            "payment_scam", "suspicious_link", "coercive_scam", "social_engineering",
        }
        if (
            not isinstance(features, list)
            or not features
            or len(features) > MAX_FEATURES
            or any(not isinstance(feature, str) or feature not in FEATURES for feature in features)
            or not isinstance(category, str)
            or category not in allowed_categories
        ):
            raise SignatureError("invalid unverified report")
        with self.lock, self.connection:
            self.connection.execute(
                "INSERT INTO unverified_reports(category, features_json, created_at) VALUES(?,?,?)",
                (category, json.dumps(sorted(set(features))), _iso(_utc_now())),
            )

    @staticmethod
    def _row_signature(row: sqlite3.Row) -> dict[str, Any]:
        features = json.loads(row["features_json"])
        signature = {
            "signature_id": row["signature_id"],
            "schema_version": row["schema_version"],
            "category": row["category"],
            "features": features,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "evidence_level": row["evidence_level"],
            "verification_status": row["verification_status"],
            "source_type": row["source_type"],
            "related_signatures": json.loads(row["related_json"]),
            "expires_at": row["expires_at"],
            "revoked": row["revoked_at"] is not None,
            "change_reason": row["change_reason"],
            "contains_message_content": False,
        }
        signature["serialized_bytes"] = len(_canonical(signature))
        return signature

    def list_signatures(self, include_inactive: bool = True) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.connection.execute("SELECT * FROM signatures ORDER BY created_at DESC").fetchall()
            signatures = [self._row_signature(row) for row in rows]
        if include_inactive:
            return signatures
        now = _utc_now()
        return [
            signature for signature in signatures
            if not signature["revoked"] and _validate_time(signature["expires_at"], "expires_at") > now
        ]

    def compare(self, features: list[str]) -> dict[str, Any]:
        if not isinstance(features, list) or len(features) > MAX_FEATURES:
            raise SignatureError("invalid feature comparison input")
        if any(not isinstance(item, str) or item not in FEATURES for item in features):
            raise SignatureError("feature comparison contains unsupported indicators")
        features = sorted(set(features))
        active = self.list_signatures(include_inactive=False)
        if not features or len(set(features)) < 2:
            result = {
                "result": "insufficient_evidence",
                "similarity": 0.0,
                "matching_features": [],
                "incoming_only_features": sorted(set(features)),
                "signature_only_features": [],
                "signature_id": None,
                "category": None,
            }
        else:
            comparisons = [
                (compare_features(features, signature["features"]), signature)
                for signature in active
            ]
            exact = [(comparison, item) for comparison, item in comparisons if comparison["result"] == "exact_match"]
            similar = [(comparison, item) for comparison, item in comparisons if comparison["result"] == "similar_pattern"]
            if exact:
                comparison, signature = exact[0]
            elif similar:
                comparison, signature = max(similar, key=lambda pair: pair[0]["similarity"])
            else:
                comparison, signature = ({
                    "result": "new_or_unknown",
                    "similarity": max((item[0]["similarity"] for item in comparisons), default=0.0),
                    "matching_features": [],
                    "incoming_only_features": sorted(set(features)),
                    "signature_only_features": [],
                }, None)
            result = {
                **comparison,
                "signature_id": signature["signature_id"] if signature else None,
                "category": signature["category"] if signature else None,
            }
        with self.lock, self.connection:
            self.connection.execute(
                "INSERT INTO detection_events(result, created_at) VALUES(?,?)",
                (result["result"], _iso(_utc_now())),
            )
        return result

    def revoke(self, signature_id: str, reason: str) -> bool:
        if not isinstance(reason, str) or reason not in CHANGE_REASONS:
            raise SignatureError("revocation reason must be an approved reason code")
        with self.lock, self.connection:
            cursor = self.connection.execute(
                "UPDATE signatures SET revoked_at=?, updated_at=?, change_reason=? WHERE signature_id=? AND revoked_at IS NULL",
                (_iso(_utc_now()), _iso(_utc_now()), reason, signature_id),
            )
            if cursor.rowcount:
                self._audit("revoked", signature_id, reason)
            return bool(cursor.rowcount)

    def update_signature(self, signature_id: str, related: list[str], reason: str) -> bool:
        if len(related) > 10 or any(not isinstance(item, str) or len(item) > 80 for item in related):
            raise SignatureError("invalid related-signature references")
        if not isinstance(reason, str) or reason not in CHANGE_REASONS:
            raise SignatureError("change reason must be an approved reason code")
        with self.lock, self.connection:
            cursor = self.connection.execute(
                "UPDATE signatures SET related_json=?, updated_at=?, change_reason=? WHERE signature_id=? AND revoked_at IS NULL",
                (json.dumps(sorted(set(related))), _iso(_utc_now()), reason, signature_id),
            )
            if cursor.rowcount:
                self._audit("updated", signature_id, reason)
            return bool(cursor.rowcount)

    def export_signature(self, signature_id: str, signing_key: bytes) -> bytes:
        if not isinstance(signing_key, bytes) or len(signing_key) < 32:
            raise SignatureError("signing key must contain at least 32 bytes")
        signature = next(
            (item for item in self.list_signatures(include_inactive=False) if item["signature_id"] == signature_id),
            None,
        )
        if signature is None:
            raise SignatureError("active signature not found")
        safe = {
            "signature_id": signature["signature_id"],
            "schema_version": signature["schema_version"],
            "category": signature["category"],
            "features": signature["features"],
            "created_at": signature["created_at"],
            "updated_at": signature["updated_at"],
            "evidence_level": signature["evidence_level"],
            "verification_status": signature["verification_status"],
            "source_type": signature["source_type"],
            "related_signatures": signature["related_signatures"],
            "expires_at": signature["expires_at"],
            "revoked": False,
            "contains_message_content": False,
        }
        payload = {"format": "airus-immunity-signature", "envelope_version": 1, "signature": safe}
        mac = hmac.new(signing_key, _canonical(payload), hashlib.sha256).hexdigest()
        envelope = {**payload, "hmac_sha256": mac}
        encoded = _canonical(envelope)
        if len(encoded) > MAX_SIGNATURE_BYTES:
            raise SignatureError("signature export exceeds size limit")
        with self.lock, self.connection:
            self._audit("exported", signature_id, "safe_signature_export")
        return encoded

    def import_signature(self, encoded: bytes, signing_key: bytes) -> tuple[dict[str, Any], bool]:
        if not isinstance(encoded, bytes) or len(encoded) > MAX_SIGNATURE_BYTES:
            raise SignatureError("signature payload exceeds size limit")
        if not isinstance(signing_key, bytes) or len(signing_key) < 32:
            raise SignatureError("signing key must contain at least 32 bytes")
        try:
            envelope = json.loads(encoded.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise SignatureError("malformed signature JSON") from exc
        if not isinstance(envelope, dict) or set(envelope) != {
            "format", "envelope_version", "signature", "hmac_sha256"
        }:
            raise SignatureError("unexpected envelope fields")
        mac = envelope.get("hmac_sha256")
        payload = {key: value for key, value in envelope.items() if key != "hmac_sha256"}
        expected = hmac.new(signing_key, _canonical(payload), hashlib.sha256).hexdigest()
        if not isinstance(mac, str) or not hmac.compare_digest(mac, expected):
            raise SignatureError("signature authenticity check failed")
        if (
            envelope["format"] != "airus-immunity-signature"
            or type(envelope["envelope_version"]) is not int
            or envelope["envelope_version"] != 1
        ):
            raise SignatureError("unsupported envelope version")
        raw = envelope["signature"]
        allowed = {
            "signature_id", "schema_version", "category", "features", "created_at",
            "updated_at", "evidence_level", "verification_status", "source_type",
            "related_signatures", "expires_at", "revoked", "contains_message_content",
        }
        if not isinstance(raw, dict) or set(raw) != allowed:
            raise SignatureError("invalid signature fields")
        if raw["schema_version"] != SCHEMA_VERSION:
            raise SignatureError("unsupported signature schema version")
        if raw["revoked"] is not False:
            raise SignatureError("revoked signatures cannot be imported")
        if not isinstance(raw["source_type"], str) or raw["source_type"] not in SOURCES:
            raise SignatureError("unsupported signature source")
        if not isinstance(raw["verification_status"], str) or raw["verification_status"] not in STATUSES - {"unverified"}:
            raise SignatureError("invalid verification status")
        if raw["evidence_level"] != "pattern_only":
            raise SignatureError("unsupported evidence level")
        if raw["contains_message_content"] is not False:
            raise SignatureError("signature must not contain message content")
        if not isinstance(raw["features"], list) or len(raw["features"]) > MAX_FEATURES:
            raise SignatureError("invalid feature list")
        if any(not isinstance(feature, str) or feature not in FEATURES for feature in raw["features"]):
            raise SignatureError("unsupported structural feature")
        if len(set(raw["features"])) != len(raw["features"]) or not raw["features"]:
            raise SignatureError("feature list must be non-empty and unique")
        if not isinstance(raw["related_signatures"], list) or len(raw["related_signatures"]) > 10:
            raise SignatureError("invalid related-signature references")
        if any(not isinstance(value, str) or not re.fullmatch(r"dna3_[a-f0-9]{32}", value) for value in raw["related_signatures"]):
            raise SignatureError("invalid related-signature reference")
        created = _validate_time(raw["created_at"], "created_at")
        updated = _validate_time(raw["updated_at"], "updated_at")
        expires = _validate_time(raw["expires_at"], "expires_at")
        if updated < created:
            raise SignatureError("updated_at precedes created_at")
        if expires <= _utc_now():
            raise SignatureError("expired signatures cannot be imported")
        allowed_categories = {
            "financial_impersonation", "credential_phishing", "reward_scam",
            "payment_scam", "suspicious_link", "coercive_scam", "social_engineering",
        }
        if not isinstance(raw["category"], str) or raw["category"] not in allowed_categories:
            raise SignatureError("unsupported signature category")
        if not isinstance(raw["signature_id"], str):
            raise SignatureError("invalid signature ID")
        expected_id = _signature_id(raw["category"], raw["features"], SCHEMA_VERSION)
        if raw["signature_id"] != expected_id:
            raise SignatureError("signature ID does not match content")
        signature = build_signature(
            raw["features"],
            raw["category"],
            raw["source_type"],
            "verified_signed",
            raw["related_signatures"],
            _iso(expires),
        )
        signature["signature_id"] = expected_id
        signature["created_at"] = _iso(created)
        signature["updated_at"] = _iso(updated)
        with self.lock, self.connection:
            result, inserted = self.insert_signature(signature)
            self._audit("imported" if inserted else "duplicate_import", result["signature_id"], "hmac_verified_safe_features")
        return result, inserted

    def stats(self) -> dict[str, Any]:
        signatures = self.list_signatures(include_inactive=True)
        now = _utc_now()
        active = [item for item in signatures if not item["revoked"] and _validate_time(item["expires_at"], "expires_at") > now]
        verified = sum(item["verification_status"] != "unverified" for item in active)
        with self.lock:
            reports = self.connection.execute("SELECT COUNT(*) FROM unverified_reports").fetchone()[0]
            revoked = sum(item["revoked"] for item in signatures)
            new_patterns = self.connection.execute(
                "SELECT COUNT(*) FROM detection_events WHERE result='new_or_unknown'"
            ).fetchone()[0]
            insufficient_evidence = self.connection.execute(
                "SELECT COUNT(*) FROM detection_events WHERE result='insufficient_evidence'"
            ).fetchone()[0]
            related_patterns = self.connection.execute(
                "SELECT COUNT(*) FROM detection_events WHERE result='similar_pattern'"
            ).fetchone()[0]
            audit = self.connection.execute("SELECT action, created_at FROM audit_log ORDER BY event_id DESC LIMIT 1").fetchone()
        return {
            "total_signatures": len(signatures),
            "active_signatures": len(active),
            "verified_signatures": verified,
            "unverified_reports": reports,
            "revoked_signatures": revoked,
            "new_patterns_detected": new_patterns,
            "insufficient_evidence": insufficient_evidence,
            "related_patterns_detected": related_patterns,
            "simulated_network_nodes": SIMULATED_NODES,
            "last_sync_status": "local_only" if audit else "not_run",
            "last_sync_at": audit["created_at"] if audit else None,
        }

    def audit_events(self, limit: int = 50) -> list[dict[str, str | None]]:
        with self.lock:
            rows = self.connection.execute(
                "SELECT action, signature_id, created_at, detail FROM audit_log ORDER BY event_id DESC LIMIT ?",
                (min(max(limit, 1), 100),),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_network_simulation(self, nodes_received: int, nodes_total: int) -> None:
        with self.lock, self.connection:
            self._audit(
                "network_simulation",
                None,
                f"simulated_nodes_received_{nodes_received}_of_{nodes_total}",
            )


def simulate_three_node_network(message: str) -> dict[str, Any]:
    """Run a deterministic A→B/C signed exchange using isolated in-memory stores."""
    key = secrets.token_bytes(32)
    node_a, node_b, node_c = (ImmunityStore(":memory:") for _ in range(SIMULATED_NODES))
    try:
        source = extract_features(message)
        if len(source["features"]) < 3:
            raise SignatureError("simulation requires at least three structural features")
        signature, _ = node_a.insert_signature(build_signature(source["features"], source["category"]))
        envelope = node_a.export_signature(signature["signature_id"], key)
        modified_features = source["features"][1:]
        phrases = {
            "urgency_pressure": "Respond immediately.",
            "financial_impersonation": "Mobile money support says",
            "payment_manipulation": "pay a service fee to restore the wallet.",
            "credential_seeking": "provide the security code.",
            "suspicious_http_link": "Visit http://example.test/verify.",
            "shortened_link": "Open https://bit.ly/verify.",
            "account_threat": "the wallet will be blocked.",
            "reward_bait": "claim your prize.",
            "threat_coercion": "This is a final warning.",
            "userinfo_link": "Visit https://user@example.test/verify.",
        }
        altered = " ".join(phrases[feature] for feature in modified_features)
        related = extract_features(altered)
        node_results = [
            {
                "node": "Node A",
                "role": "origin",
                "result": node_a.compare(source["features"]),
                "received": True,
            }
        ]
        for node_name, store in (("Node B", node_b), ("Node C", node_c)):
            imported, inserted = store.import_signature(envelope, key)
            comparison = store.compare(related["features"])
            node_results.append(
                {
                    "node": node_name,
                    "role": "simulated_peer",
                    "received": inserted,
                    "signature_id": imported["signature_id"],
                    "result": comparison,
                }
            )
        return {
            "simulation": True,
            "network_type": "local_in_memory_simulation",
            "shared_signature": signature,
            "export_bytes": len(envelope),
            "nodes": node_results,
            "nodes_received": sum(bool(item["received"]) for item in node_results),
            "nodes_total": SIMULATED_NODES,
            "import_export_verified": all(item["received"] for item in node_results),
            "original_features": source["features"],
            "modified_features": related["features"],
            "shared_raw_message": False,
        }
    finally:
        node_a.close()
        node_b.close()
        node_c.close()


def evaluate_synthetic_dataset(dataset: dict[str, Any]) -> dict[str, Any]:
    """Report deterministic counts for fixture-defined related/unrelated pairs."""
    examples = dataset.get("examples")
    if not isinstance(examples, list):
        raise SignatureError("synthetic dataset must include examples")
    extracted: dict[str, dict[str, Any]] = {}
    for item in examples:
        if not isinstance(item, dict) or set(item) != {"id", "family", "message", "label"}:
            raise SignatureError("invalid synthetic dataset example")
        extracted[item["id"]] = {**extract_features(item["message"]), "family": item["family"], "label": item["label"]}
    exact = similar = unrelated_matches = missed_related = 0
    false_match_cases: list[list[str]] = []
    missed_related_cases: list[list[str]] = []
    related_total = unrelated_total = 0
    pairs = dataset.get("pairs", [])
    for pair in pairs:
        if not isinstance(pair, list) or len(pair) != 3:
            raise SignatureError("invalid synthetic comparison pair")
        left, right, expected = pair
        a, b = extracted[left], extracted[right]
        result = compare_features(a["features"], b["features"])["result"]
        if expected == "related":
            related_total += 1
            if result in {"exact_match", "similar_pattern"}:
                exact += result == "exact_match"
                similar += result == "similar_pattern"
            else:
                missed_related += 1
                missed_related_cases.append([left, right])
        elif expected == "unrelated":
            unrelated_total += 1
            is_match = result in {"exact_match", "similar_pattern"}
            unrelated_matches += is_match
            if is_match:
                false_match_cases.append([left, right])
        else:
            raise SignatureError("unsupported pair label")
    return {
        "dataset_id": dataset.get("dataset_id"),
        "examples": len(extracted),
        "related_pairs": related_total,
        "exact_matches": exact,
        "similar_matches": similar,
        "exact_match_rate": exact / related_total if related_total else None,
        "related_detection_recall": (exact + similar) / related_total if related_total else None,
        "missed_related_pairs": missed_related,
        "missed_related_cases": missed_related_cases,
        "unrelated_pairs": unrelated_total,
        "false_matches_on_unrelated": unrelated_matches,
        "false_match_cases": false_match_cases,
        "false_match_rate": unrelated_matches / unrelated_total if unrelated_total else None,
        "synthetic_only": True,
    }


def seed_synthetic_fixtures(store: ImmunityStore) -> None:
    fixtures = (
        (
            "financial_impersonation",
            ["urgency_pressure", "financial_impersonation", "payment_manipulation",
             "credential_seeking", "account_threat"],
        ),
        (
            "reward_scam",
            ["urgency_pressure", "reward_bait", "payment_manipulation"],
        ),
        (
            "coercive_scam",
            ["threat_coercion", "urgency_pressure"],
        ),
    )
    for category, features in fixtures:
        store.insert_signature(build_signature(features, category))


def get_shared_signing_key(raw_key: str | None) -> bytes:
    if not raw_key:
        raise SignatureError("AIRUS_IMMUNITY_SIGNING_KEY is not configured")
    key = raw_key.encode("utf-8")
    if len(key) < 32:
        raise SignatureError("AIRUS_IMMUNITY_SIGNING_KEY must be at least 32 bytes")
    return key


def simulate_dataset_file(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as file:
        dataset = json.load(file)
    return evaluate_synthetic_dataset(dataset)


def main() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    dataset_path = root / "tests" / "data" / "immunity_synthetic_v1.json"
    with dataset_path.open(encoding="utf-8") as file:
        dataset = json.load(file)
    sample = dataset["examples"][0]["message"]
    sample_pattern = extract_features(sample)
    simulation = simulate_three_node_network(sample)
    print(json.dumps({
        "benchmark": evaluate_synthetic_dataset(dataset),
        "simulation": {
            "nodes_received": simulation["nodes_received"],
            "nodes_total": simulation["nodes_total"],
            "import_export_verified": simulation["import_export_verified"],
            "export_bytes": simulation["export_bytes"],
            "signature_bytes": simulation["shared_signature"]["serialized_bytes"],
            "v3_fingerprint_bytes": sample_pattern["fingerprint"]["serialized_bytes"],
            "node_results": [
                {"node": node["node"], "match": node["result"]["result"], "similarity": node["result"]["similarity"]}
                for node in simulation["nodes"]
            ],
        },
        "scope": "synthetic_local_only",
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
