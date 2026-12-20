"""Deterministic, explainable analysis for the AIRUS local prototype."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import re
from urllib.parse import urlsplit


MAX_MESSAGE_LENGTH = 5_000

_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "credential_request",
        re.compile(r"\b(?:pin|otp|one[- ]time password|verification code|password)\b", re.I),
        "Requests a PIN, OTP, password, or verification code.",
    ),
    (
        "urgent_action",
        re.compile(r"\b(?:urgent|immediately|within\s+\d+\s*(?:minutes?|hours?)|act now|account.*(?:blocked|suspended))\b", re.I),
        "Uses urgency or a threat of account restriction.",
    ),
    (
        "payment_action",
        re.compile(r"\b(?:send|pay|transfer|deposit|cash out|refund)\b.{0,60}\b(?:money|cash|shillings|mobile money|fee|account)\b", re.I),
        "Pressures the reader to make or redirect a payment.",
    ),
    (
        "impersonation_claim",
        re.compile(r"\b(?:mobile money|mtn|airtel money|bank|customer care|support team)\b", re.I),
        "Claims an association with a financial or support service.",
    ),
)
_URL_RE = re.compile(r"https?://[^\s<>'\"]+", re.I)
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "shorturl.at"}


def _validate_message(message: object) -> str:
    if not isinstance(message, str):
        raise ValueError("message must be a string")
    if not message.strip():
        raise ValueError("message must not be empty")
    if len(message) > MAX_MESSAGE_LENGTH:
        raise ValueError(f"message must be at most {MAX_MESSAGE_LENGTH} characters")
    return message


def _extract_urls(message: str) -> list[dict[str, str | bool]]:
    results: list[dict[str, str | bool]] = []
    for raw_url in _URL_RE.findall(message):
        candidate = raw_url.rstrip(".,;:!?)]}")
        try:
            parsed = urlsplit(candidate)
            hostname = (parsed.hostname or "").lower()
        except ValueError:
            parsed = None
            hostname = ""
        suspicious = (
            parsed is None
            or parsed.scheme != "https"
            or not hostname
            or hostname in _SHORTENERS
            or (parsed is not None and "@" in parsed.netloc)
        )
        results.append(
            {
                "url": candidate,
                "host": hostname,
                "suspicious_indicators": suspicious,
            }
        )
    return results


def analyze_message(message: object) -> dict[str, object]:
    """Return transparent heuristic findings; no external AI or network calls."""
    text = _validate_message(message)
    findings = [
        {"code": code, "explanation": explanation}
        for code, pattern, explanation in _RULES
        if pattern.search(text)
    ]
    urls = _extract_urls(text)
    if any(item["suspicious_indicators"] for item in urls):
        findings.append(
            {
                "code": "suspicious_url",
                "explanation": "Contains a non-HTTPS, shortened, or malformed link indicator; the link was not opened.",
            }
        )
    feature_codes = sorted({item["code"] for item in findings})
    if len(feature_codes) >= 2:
        classification = "suspicious"
    elif feature_codes:
        classification = "needs_review"
    else:
        classification = "no_rule_match"

    return {
        "classification": classification,
        "analysis_type": "deterministic_rules",
        "rule_set": "airus-rules-v1",
        "findings": findings,
        "urls": urls,
        "scam_dna": build_scam_dna(feature_codes),
    }


def build_scam_dna(feature_codes: list[str]) -> dict[str, object]:
    """Fingerprint sorted pattern labels without including original content."""
    canonical = json.dumps(
        {"version": 1, "features": sorted(set(feature_codes))},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    signature = {"version": 1, "features": sorted(set(feature_codes)), "sha256": digest}
    encoded = json.dumps(signature, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return {
        **signature,
        "serialized_bytes": len(encoded),
        "contains_message_content": False,
    }


def create_evidence_report(message: object, analysis: dict[str, object]) -> dict[str, object]:
    """Build an ephemeral incident report with a digest of the submitted text."""
    text = _validate_message(message)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return {
        "report_version": 1,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source": "user_submitted_demo",
        "original_message": text,
        "original_message_sha256": digest,
        "analysis": analysis,
        "retention": "not_stored_by_server",
    }
