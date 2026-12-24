import json
from http.server import ThreadingHTTPServer
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch
import os

from airus.ai import AIConfig, AIInference
from airus.immunity import ImmunityStore, seed_synthetic_fixtures
import server
from server import AirusHandler


class HttpApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server._inference = AIInference(AIConfig("none", "", "", None, 0.0, 0))
        server._immunity_store = ImmunityStore()
        seed_synthetic_fixtures(server._immunity_store)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), AirusHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)
        server._immunity_store.close()
        server._immunity_store = None

    def request(self, path, payload=None):
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.base_url + path,
            data=data,
            headers={"Content-Type": "application/json"} if data is not None else {},
        )
        try:
            response = urllib.request.urlopen(request, timeout=2)
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())
        with response:
            return response.status, json.loads(response.read())

    def test_health_and_analysis_endpoints(self):
        status, health = self.request("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["rule_analysis"], "deterministic_rules")
        self.assertIn(health["ai_status"], {"configured", "not_configured"})

        status, result = self.request(
            "/api/analyze",
            {"message": "Mobile Money account blocked; send your OTP urgently"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["classification"], "suspicious")

    def test_hybrid_analysis_keeps_rule_and_ai_sections(self):
        status, result = self.request(
            "/api/analyze",
            {"message": "Mobile Money account blocked; send your OTP urgently"},
        )
        self.assertEqual(status, 200)
        self.assertIn("rule_analysis", result)
        self.assertIn("ai_analysis", result)
        self.assertIn("combined_assessment", result)

    def test_trap_engage_scans_message_and_starts_contained_decoy(self):
        status, result = self.request(
            "/api/trap/engage",
            {"message": "URGENT: Mobile Money account blocked. Send your OTP now."},
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["classification"], "suspicious")
        self.assertTrue(result["findings"])
        self.assertEqual(result["external_contact"], "none")
        self.assertFalse(result["persistent_message_storage"])
        self.assertEqual(result["decoy"]["external_contact"], "none")
        self.assertIn(result["decoy"]["mode"], {"scripted_fallback", "safety_guard", "real_ai"})
        self.assertEqual(result["threat_intelligence"]["source"], "local_synthetic_fixtures_and_user_reports")
        self.assertNotIn("original_message", result)
        self.assertIn(result["session_id"], server._decoy_sessions)

    def test_expired_decoy_sessions_are_pruned_before_new_engagement(self):
        import time

        expired_id = "expired-session-id-1234"
        server._decoy_sessions[expired_id] = {
            "created": time.monotonic() - server.DECOY_SESSION_TTL_SECONDS - 1,
            "history": [],
            "personality": "cautious_verification",
        }
        status, result = self.request(
            "/api/trap/engage",
            {"message": "Please explain this account request."},
        )
        self.assertEqual(status, 200)
        self.assertNotIn(expired_id, server._decoy_sessions)
        self.assertIn(result["session_id"], server._decoy_sessions)

    def test_trap_engagement_continues_and_tracks_followup_indicators(self):
        status, started = self.request(
            "/api/trap/engage",
            {"message": "Hello, I need help with your account."},
        )
        self.assertEqual(status, 200)
        status, reply = self.request(
            "/api/decoy/reply",
            {"session_id": started["session_id"], "message": "Send your PIN to receive the refund."},
        )
        self.assertEqual(status, 200)
        self.assertEqual(reply["external_contact"], "none")
        self.assertEqual(reply["analysis"]["classification"], "needs_review")
        self.assertIn("credential_request", [item["code"] for item in reply["analysis"]["findings"]])
        self.assertIn("threat_intelligence", reply)

    def test_decoy_session_context_and_explicit_mode(self):
        status, started = self.request("/api/decoy/start", {})
        self.assertEqual(status, 200)
        session_id = started["session_id"]
        status, reply = self.request(
            "/api/decoy/reply",
            {"session_id": session_id, "message": "They asked for my OTP"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(reply["external_contact"], "none")
        self.assertIn(reply["mode"], {"real_ai", "scripted_fallback", "safety_guard"})

    def test_concurrent_decoy_starts_create_unique_sessions(self):
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=8) as pool:
            responses = list(pool.map(
                lambda _: self.request("/api/decoy/start", {}),
                range(12),
            ))
        self.assertTrue(all(status == 200 for status, _ in responses))
        session_ids = [result["session_id"] for _, result in responses]
        self.assertEqual(len(set(session_ids)), 12)
        self.assertTrue(all(session_id in server._decoy_sessions for session_id in session_ids))

    def test_decoy_end_closes_session_and_prevents_followup(self):
        status, started = self.request("/api/decoy/start", {})
        self.assertEqual(status, 200)
        session_id = started["session_id"]
        self.assertIn(session_id, server._decoy_sessions)

        status, ended = self.request("/api/decoy/end", {"session_id": session_id})
        self.assertEqual(status, 200)
        self.assertTrue(ended["ended"])
        self.assertEqual(ended["external_contact"], "none")
        self.assertNotIn(session_id, server._decoy_sessions)

        status, error = self.request(
            "/api/decoy/reply",
            {"session_id": session_id, "message": "Hello again"},
        )
        self.assertEqual(status, 400)
        self.assertIn("session not found", error["error"])

    def test_scam_dna_v2_comparison_is_available(self):
        status, result = self.request(
            "/api/scam-dna/compare",
            {
                "left_features": ["urgent_action", "credential_request"],
                "right_features": ["credential_request", "urgent_action"],
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["similarity"], 1.0)
        self.assertFalse(result["contains_message_content"])

    def test_immunity_analyze_reports_match_and_private_free_overview(self):
        status, result = self.request(
            "/api/immunity/analyze",
            {
                "message": "SIMULATED SCAMMER: URGENT Mobile Money account blocked. "
                           "Pay the reactivation fee and send the verification code."
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["comparison"]["result"], "exact_match")
        status, overview = self.request("/api/immunity/overview")
        self.assertEqual(status, 200)
        self.assertEqual(overview["stats"]["total_signatures"], 3)
        self.assertEqual(overview["network_claim"], "simulated_local_nodes_only")

    def test_three_node_simulation_route(self):
        status, result = self.request(
            "/api/immunity/simulate",
            {
                "message": "SIMULATED SCAMMER: URGENT mobile money account blocked. "
                           "Pay the reactivation fee and send the verification code."
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(result["nodes_received"], 3)
        self.assertEqual(result["nodes"][1]["result"]["result"], "similar_pattern")

    def test_phone_guard_sample_upload_and_invalid_upload(self):
        sample_request = urllib.request.Request(
            self.base_url + "/api/phone-guard/sample",
            method="GET",
        )
        with urllib.request.urlopen(sample_request, timeout=2) as response:
            sample = response.read()
            self.assertEqual(response.headers["X-APK-Sample"], "synthetic-not-installable")
        request = urllib.request.Request(
            self.base_url + "/api/phone-guard/analyze",
            data=sample,
            headers={
                "Content-Type": "application/vnd.android.package-archive",
                "X-APK-Filename": "controlled-sample.apk",
            },
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5) as response:
            report = json.load(response)
        self.assertTrue(report["sample_fixture"])
        self.assertEqual(report["execution"], "not_executed")
        self.assertEqual(report["risk_assessment"]["outcome"], "HIGH RISK")

        invalid = urllib.request.Request(
            self.base_url + "/api/phone-guard/analyze",
            data=b"not an apk",
            headers={"Content-Type": "application/octet-stream"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as error:
            urllib.request.urlopen(invalid, timeout=2)
        self.assertEqual(error.exception.code, 400)

    def test_signed_import_export_api_deduplicates_without_returning_key(self):
        signature = server._immunity_store.list_signatures()[0]
        with patch.dict(os.environ, {"AIRUS_IMMUNITY_SIGNING_KEY": "test-key-not-for-production-1234567890"}):
            status, exported = self.request(
                "/api/immunity/export",
                {"signature_id": signature["signature_id"]},
            )
            self.assertEqual(status, 200)
            self.assertNotIn("signing", json.dumps(exported).lower())
            status, imported = self.request(
                "/api/immunity/import",
                {"payload_base64": exported["payload_base64"]},
            )
        self.assertEqual(status, 200)
        self.assertTrue(imported["duplicate"])
        self.assertNotIn("test-key", json.dumps(imported))


    def test_bad_input_and_unknown_routes_have_error_statuses(self):
        status, _ = self.request("/api/analyze", {"message": ""})
        self.assertEqual(status, 400)
        status, _ = self.request("/api/not-a-route")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
