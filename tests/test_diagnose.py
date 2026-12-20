import unittest
from unittest.mock import patch

from airus.ai import AIConfig, AIProviderError
from airus.diagnose import run_diagnostic


class DiagnosticTests(unittest.TestCase):
    def test_unconfigured_provider_is_reported_without_attempting_connection(self):
        with patch(
            "airus.diagnose.load_ai_config",
            return_value=AIConfig("none", "", "", None, 0.0, 0),
        ):
            result, success = run_diagnostic()
        self.assertFalse(success)
        self.assertFalse(result["provider_configured"])
        self.assertEqual(result["connection"], "not_attempted")
        self.assertNotIn("api_key", result)

    def test_success_reports_latency_and_validation_without_payload_or_key(self):
        class FakeInference:
            config = AIConfig("huggingface", "sample-model", "https://invalid", "secret", 2.0, 300)

            def chat_json(self, *_args, **_kwargs):
                return {"status": "ok"}

        with (
            patch("airus.diagnose.load_ai_config", return_value=FakeInference.config),
            patch("airus.diagnose.AIInference", return_value=FakeInference()),
        ):
            result, success = run_diagnostic()
        self.assertTrue(success)
        self.assertEqual(result["connection"], "successful")
        self.assertEqual(result["response_validation"], "passed")
        self.assertEqual(result["model"], "sample-model")
        self.assertNotIn("secret", str(result))
        self.assertNotIn("api_key", result)

    def test_missing_credential_reports_unconfigured_without_leaking_error(self):
        error = AIProviderError("AI provider is enabled but no API key is configured")
        with (
            patch("airus.diagnose.load_ai_config", side_effect=error),
            patch.dict("os.environ", {"AIRUS_AI_PROVIDER": "huggingface", "AIRUS_AI_MODEL": "sample/model"}),
        ):
            result, success = run_diagnostic()
        self.assertFalse(success)
        self.assertFalse(result["provider_configured"])
        self.assertEqual(result["connection"], "not_attempted")
        self.assertEqual(result["model"], "sample/model")
        self.assertNotIn("api_key", result)


if __name__ == "__main__":
    unittest.main()
