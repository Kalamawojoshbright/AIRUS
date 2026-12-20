"""Local scripted counterpart for the AIRUS controlled decoy demonstration."""

from __future__ import annotations

import re


def simulated_reply(message: object) -> dict[str, str]:
    if not isinstance(message, str) or not message.strip() or len(message) > 1_000:
        raise ValueError("reply must be a non-empty string of at most 1000 characters")

    lowered = message.lower()
    if re.search(r"\b(pin|otp|password|code)\b", lowered):
        reply = "I don't share codes in chat. Can you tell me the official way to verify this request?"
        tactic = "credential_pressure"
    elif re.search(r"\b(link|website|url)\b", lowered):
        reply = "I won't open unexpected links. What is the organization's official website?"
        tactic = "link_redirection"
    elif re.search(r"\b(pay|send|transfer|money|fee)\b", lowered):
        reply = "I need to verify any payment request through the official service first."
        tactic = "payment_pressure"
    else:
        reply = "I need time to check this safely. Please explain the request without asking for private details."
        tactic = "unspecified_pressure"

    return {
        "reply": reply,
        "tactic": tactic,
        "simulation": "local_scripted",
        "external_contact": "none",
    }
