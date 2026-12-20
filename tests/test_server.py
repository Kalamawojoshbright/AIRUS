import json
from http.server import ThreadingHTTPServer
import threading
import unittest
import urllib.error
import urllib.request

from airus.ai import AIConfig, AIInference
import server
from server import AirusHandler


class HttpApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server._inference = AIInference(AIConfig("none", "", "", None, 0.0, 0))
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), AirusHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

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

    def test_bad_input_and_unknown_routes_have_error_statuses(self):
        status, _ = self.request("/api/analyze", {"message": ""})
        self.assertEqual(status, 400)
        status, _ = self.request("/api/not-a-route")
        self.assertEqual(status, 404)


if __name__ == "__main__":
    unittest.main()
