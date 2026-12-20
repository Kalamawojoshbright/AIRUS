import hashlib
import json
import unittest

from airus.engine import analyze_message, build_scam_dna, create_evidence_report
from airus.simulation import simulated_reply


class AnalyzeMessageTests(unittest.TestCase):
    def test_fake_mobile_money_message_has_explainable_signals(self):
        result = analyze_message(
            "URGENT: Mobile Money account blocked. Send the verification code immediately."
        )
        self.assertEqual(result["classification"], "suspicious")
        codes = {finding["code"] for finding in result["findings"]}
        self.assertIn("urgent_action", codes)
        self.assertIn("credential_request", codes)
        self.assertIn("impersonation_claim", codes)
        self.assertEqual(result["analysis_type"], "deterministic_rules")

    def test_benign_message_does_not_match_rules(self):
        result = analyze_message("See you at the library after class.")
        self.assertEqual(result["classification"], "no_rule_match")
        self.assertEqual(result["findings"], [])

    def test_http_and_shortened_urls_are_flagged_without_fetching(self):
        result = analyze_message("Please check http://bit.ly/example")
        self.assertEqual(result["classification"], "needs_review")
        self.assertTrue(result["urls"][0]["suspicious_indicators"])
        self.assertEqual(result["urls"][0]["host"], "bit.ly")

    def test_malformed_url_is_reported_instead_of_crashing(self):
        result = analyze_message("Check https://[::1")
        self.assertEqual(result["classification"], "needs_review")
        self.assertTrue(result["urls"][0]["suspicious_indicators"])

    def test_invalid_input_is_rejected(self):
        for message in ("", "  ", None, "x" * 5_001):
            with self.subTest(message=message if isinstance(message, str) else type(message)):
                with self.assertRaises(ValueError):
                    analyze_message(message)


class ScamDnaTests(unittest.TestCase):
    def test_signature_is_stable_and_excludes_message_content(self):
        first = build_scam_dna(["urgent_action", "credential_request"])
        second = build_scam_dna(["credential_request", "urgent_action"])
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertFalse(first["contains_message_content"])
        self.assertLessEqual(first["serialized_bytes"], 1_024)


class EvidenceAndSimulationTests(unittest.TestCase):
    def test_evidence_report_hashes_original_utf8_message(self):
        message = "Mobile Money request: verify now"
        report = create_evidence_report(message, analyze_message(message))
        self.assertEqual(
            report["original_message_sha256"],
            hashlib.sha256(message.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(report["retention"], "not_stored_by_server")
        json.dumps(report)

    def test_decoy_simulation_never_contacts_external_party(self):
        result = simulated_reply("They asked for my OTP")
        self.assertEqual(result["tactic"], "credential_pressure")
        self.assertEqual(result["simulation"], "local_scripted")
        self.assertEqual(result["external_contact"], "none")


if __name__ == "__main__":
    unittest.main()
