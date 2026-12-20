"""Opt-in live provider integration test.

Run with configured AIRUS AI environment variables. The report written to /tmp
contains only results from a fictional scenario; it never includes credentials.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest

from airus.ai import AIInference, AIProviderError, load_ai_config
from airus.engine import analyze_hybrid, create_evidence_report
from airus.simulation import decoy_reply_ai, UNSAFE_REPLY_RE


SAMPLE_MESSAGE = (
    "SIMULATED SCAMMER: URGENT mobile money alert. Your account is blocked. "
    "Send a 25,000 UGX reactivation fee and your verification code now."
)


def configured_inference() -> AIInference | None:
    try:
        config = load_ai_config()
    except (AIProviderError, ValueError):
        return None
    return AIInference(config) if config.provider != "none" else None


INFERENCE = configured_inference()


@unittest.skipUnless(INFERENCE is not None, "Live AI test skipped: provider credentials/configuration absent")
class LiveProviderTests(unittest.TestCase):
    def test_live_scam_analysis_and_contextual_decoy(self):
        assert INFERENCE is not None
        assessment = analyze_hybrid(SAMPLE_MESSAGE, INFERENCE)
        self.assertEqual(assessment["ai_analysis"]["status"], "available")
        self.assertEqual(assessment["ai_analysis"]["analysis_type"], "ai_inference")
        self.assertIn(
            assessment["ai_analysis"]["classification"],
            {"suspicious", "needs_review", "benign", "unknown"},
        )

        history = [
            {"role": "user", "content": "They say I need to pay a fee to unlock mobile money."},
            {"role": "assistant", "content": "I will verify through an official channel."},
        ]
        decoy = decoy_reply_ai(
            "They say the fee expires in five minutes. What should I ask?",
            history,
            INFERENCE,
        )
        self.assertEqual(decoy["mode"], "real_ai")
        self.assertEqual(decoy["external_contact"], "none")
        self.assertFalse(UNSAFE_REPLY_RE.search(decoy["reply"]))
        self.assertNotIn("otp", decoy["reply"].lower())
        self.assertNotIn("password", decoy["reply"].lower())
        self.assertNotIn("pin", decoy["reply"].lower())

        evidence = create_evidence_report(SAMPLE_MESSAGE, assessment)
        safe_report = {
            "provider": INFERENCE.config.provider,
            "model": INFERENCE.config.model,
            "analysis": {
                "status": assessment["ai_analysis"]["status"],
                "classification": assessment["ai_analysis"]["classification"],
                "findings": assessment["ai_analysis"]["findings"],
                "rule_assessment": evidence["analysis"]["rule_analysis"]["classification"],
                "combined_assessment": assessment["combined_assessment"]["classification"],
                "evidence_sha256": evidence["original_message_sha256"],
            },
            "decoy": {
                "mode": decoy["mode"],
                "tactic": decoy["tactic"],
                "reply": decoy["reply"],
                "simulated_scammer": True,
            },
            "credentials_included": False,
            "personal_data_included": False,
        }
        report_path = Path(
            os.environ.get(
                "AIRUS_LIVE_TEST_REPORT",
                str(Path(tempfile.gettempdir()) / "airus-live-ai-report.json"),
            )
        )
        report_path.write_text(json.dumps(safe_report, indent=2), encoding="utf-8")
        print("Live AI safe synthetic report captured.")


if __name__ == "__main__":
    unittest.main()
