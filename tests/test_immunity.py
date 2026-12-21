from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import unittest

from airus.immunity import (
    FEATURES,
    MAX_SIGNATURE_BYTES,
    ImmunityStore,
    SignatureError,
    _canonical,
    build_signature,
    compare_features,
    evaluate_synthetic_dataset,
    extract_features,
    simulate_three_node_network,
)


KEY = b"unit-test-only-shared-key-not-a-production-secret"
DATASET = Path(__file__).parent / "data" / "immunity_synthetic_v1.json"


def signed_envelope(signature: dict[str, object]) -> bytes:
    payload = {
        "format": "airus-immunity-signature",
        "envelope_version": 1,
        "signature": signature,
    }
    return _canonical({
        **payload,
        "hmac_sha256": hmac.new(KEY, _canonical(payload), hashlib.sha256).hexdigest(),
    })


class FeatureExtractionTests(unittest.TestCase):
    def test_extracts_structural_signals_without_personal_content(self):
        private_message = (
            "URGENT MTN Mobile Money account blocked. Pay 20,000 UGX and send OTP "
            "to 0772123456 for reward. https://bit.ly/claim"
        )
        result = extract_features(private_message)
        self.assertIn("urgency_pressure", result["features"])
        self.assertIn("financial_impersonation", result["features"])
        self.assertIn("credential_seeking", result["features"])
        self.assertIn("shortened_link", result["features"])
        self.assertIn("userinfo_link", extract_features("https://alice:secret@example.test/")["features"])
        self.assertNotIn("0772123456", json.dumps(result))
        self.assertNotIn("20,000", json.dumps(result))
        self.assertFalse(result["contains_message_content"])

    def test_v3_fingerprint_is_stable_and_measures_compact_json(self):
        first = extract_features(
            "URGENT Mobile Money account blocked. Pay the service fee and send OTP."
        )["fingerprint"]
        second = extract_features(
            "Mobile money support: provide OTP and pay service fee immediately; account suspended."
        )["fingerprint"]
        self.assertEqual(first["signature_id"], second["signature_id"])
        self.assertEqual(first["serialized_bytes"], second["serialized_bytes"])
        self.assertGreater(first["serialized_bytes"], 0)
        self.assertFalse(first["contains_message_content"])
        canonical = json.dumps(
            {
                "schema_version": first["schema_version"],
                "signature_id": first["signature_id"],
                "category": first["category"],
                "features": first["features"],
            },
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        self.assertEqual(first["serialized_bytes"], len(canonical))

    def test_malformed_input_and_unknown_feature_comparisons_are_rejected(self):
        with self.assertRaises(SignatureError):
            extract_features(" ")
        with self.assertRaises(SignatureError):
            compare_features(["private_phone_number"], ["urgency_pressure"])


class SimilarityAndDatasetTests(unittest.TestCase):
    def test_related_rewording_is_similar_but_not_exact(self):
        original = extract_features(
            "URGENT Mobile Money account blocked. Pay the reactivation fee and send the verification code immediately."
        )
        modified = extract_features(
            "Mobile money support says your wallet will be locked. Provide the security code and pay a service fee to restore it now."
        )
        result = compare_features(original["features"], modified["features"])
        self.assertEqual(result["result"], "similar_pattern")
        self.assertLess(result["similarity"], 1.0)
        self.assertGreaterEqual(len(result["matching_features"]), 2)

    def test_synthetic_dataset_measures_no_unrelated_false_matches(self):
        dataset = json.loads(DATASET.read_text(encoding="utf-8"))
        results = evaluate_synthetic_dataset(dataset)
        self.assertEqual(results["related_pairs"], 4)
        self.assertEqual(results["exact_matches"], 1)
        self.assertEqual(results["similar_matches"], 3)
        self.assertEqual(results["exact_match_rate"], 0.25)
        self.assertEqual(results["related_detection_recall"], 1.0)
        self.assertEqual(results["missed_related_pairs"], 0)
        self.assertEqual(results["unrelated_pairs"], 4)
        self.assertEqual(results["false_matches_on_unrelated"], 0)
        self.assertEqual(results["false_match_rate"], 0.0)
        self.assertEqual(results["false_match_cases"], [])
        self.assertTrue(results["synthetic_only"])


class SignatureStoreTests(unittest.TestCase):
    def setUp(self):
        self.store = ImmunityStore()

    def tearDown(self):
        self.store.close()

    def create(self):
        return build_signature(
            ["urgency_pressure", "financial_impersonation", "credential_seeking"],
            "financial_impersonation",
        )

    def test_store_deduplicates_and_matches_with_explanations(self):
        created, inserted = self.store.insert_signature(self.create())
        duplicate, duplicate_inserted = self.store.insert_signature(self.create())
        self.assertTrue(inserted)
        self.assertFalse(duplicate_inserted)
        self.assertEqual(created["signature_id"], duplicate["signature_id"])
        result = self.store.compare(["urgency_pressure", "financial_impersonation", "credential_seeking"])
        self.assertEqual(result["result"], "exact_match")
        self.assertEqual(len(result["matching_features"]), 3)
        self.assertGreater(created["serialized_bytes"], 0)

    def test_insufficient_evidence_is_not_reported_as_match(self):
        self.store.insert_signature(self.create())
        self.assertEqual(self.store.compare([])["result"], "insufficient_evidence")
        self.assertEqual(self.store.compare(["urgency_pressure"])["result"], "insufficient_evidence")
        self.assertEqual(
            compare_features(["urgency_pressure"], ["urgency_pressure"])["result"],
            "insufficient_evidence",
        )

    def test_signed_import_and_duplicate_import(self):
        signature, _ = self.store.insert_signature(self.create())
        envelope = self.store.export_signature(signature["signature_id"], KEY)
        peer = ImmunityStore()
        try:
            imported, inserted = peer.import_signature(envelope, KEY)
            duplicate, inserted_again = peer.import_signature(envelope, KEY)
            self.assertTrue(inserted)
            self.assertFalse(inserted_again)
            self.assertEqual(imported["signature_id"], duplicate["signature_id"])
            self.assertEqual(imported["verification_status"], "verified_signed")
        finally:
            peer.close()

    def test_bad_hmac_malformed_and_oversized_payloads_are_rejected(self):
        with self.assertRaises(SignatureError):
            self.store.import_signature(b"{", KEY)
        with self.assertRaises(SignatureError):
            self.store.import_signature(b"x" * (MAX_SIGNATURE_BYTES + 1), KEY)
        signature, _ = self.store.insert_signature(self.create())
        envelope = bytearray(self.store.export_signature(signature["signature_id"], KEY))
        envelope[-3] ^= 1
        peer = ImmunityStore()
        with self.assertRaises(SignatureError):
            peer.import_signature(bytes(envelope), KEY)
        peer.close()

    def test_schema_version_revocation_expiration_and_extra_fields_rejected(self):
        stored, _ = self.store.insert_signature(self.create())
        base = json.loads(self.store.export_signature(stored["signature_id"], KEY))["signature"]
        cases = []
        version = dict(base)
        version["schema_version"] = 99
        cases.append(version)
        revoked = dict(base)
        revoked["revoked"] = True
        cases.append(revoked)
        expired = dict(base)
        expired["expires_at"] = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
        cases.append(expired)
        personal = dict(base)
        personal["phone_number"] = "0772123456"
        cases.append(personal)
        malicious = dict(base)
        malicious["executable"] = "import os; os.system('echo unsafe')"
        cases.append(malicious)
        private_flag = dict(base)
        private_flag["contains_message_content"] = True
        cases.append(private_flag)
        for signature in cases:
            with self.subTest(signature=list(signature)):
                with self.assertRaises(SignatureError):
                    self.store.import_signature(signed_envelope(signature), KEY)

    def test_revoke_and_expiry_remove_signatures_from_comparison(self):
        signature, _ = self.store.insert_signature(self.create())
        self.assertTrue(self.store.revoke(signature["signature_id"], "operator_revocation"))
        result = self.store.compare(signature["features"])
        self.assertEqual(result["result"], "new_or_unknown")

        expired = self.create()
        expired["expires_at"] = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        expired_store = ImmunityStore()
        try:
            expired_store.insert_signature(expired)
            self.assertEqual(expired_store.stats()["active_signatures"], 0)
        finally:
            expired_store.close()

    def test_audit_and_signature_payload_do_not_contain_raw_input(self):
        message = "URGENT Mobile Money OTP request to 0772123456"
        features = extract_features(message)
        signature, _ = self.store.insert_signature(
            build_signature(features["features"], features["category"])
        )
        exported = self.store.export_signature(signature["signature_id"], KEY)
        exported_text = exported.decode("utf-8")
        audit_text = json.dumps(self.store.audit_events())
        self.assertNotIn("0772123456", exported_text + audit_text)
        self.assertNotIn("URGENT", exported_text + audit_text)
        self.assertFalse(signature["contains_message_content"])

    def test_unknown_reports_are_stored_separately_as_unverified(self):
        unknown = extract_features(
            "SIMULATED SCAMMER: URGENT final warning. Police will take legal action unless you respond."
        )
        self.assertEqual(self.store.compare(unknown["features"])["result"], "new_or_unknown")
        self.store.add_unverified_report(unknown["features"], unknown["category"])
        stats = self.store.stats()
        self.assertEqual(stats["unverified_reports"], 1)
        self.assertEqual(stats["total_signatures"], 0)


class NetworkSimulationTests(unittest.TestCase):
    def test_three_node_network_propagates_only_safe_signature(self):
        message = (
            "SIMULATED SCAMMER: URGENT mobile money account blocked. "
            "Pay the reactivation fee and send the verification code."
        )
        result = simulate_three_node_network(message)
        self.assertTrue(result["simulation"])
        self.assertFalse(result["shared_raw_message"])
        self.assertEqual(result["nodes_received"], 3)
        self.assertEqual(result["nodes_total"], 3)
        self.assertTrue(result["import_export_verified"])
        self.assertEqual(result["nodes"][1]["result"]["result"], "similar_pattern")
        self.assertEqual(result["nodes"][2]["result"]["result"], "similar_pattern")
        self.assertTrue(all(node["received"] for node in result["nodes"]))
        self.assertGreater(result["export_bytes"], result["shared_signature"]["serialized_bytes"])


if __name__ == "__main__":
    unittest.main()
