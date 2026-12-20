"""Safe provider connectivity check; prints no credentials or provider payloads."""

from __future__ import annotations

import json
import os
import sys
from time import perf_counter

from airus.ai import AIInference, AIProviderError, load_ai_config


def run_diagnostic() -> tuple[dict[str, object], bool]:
    selected_provider = os.environ.get("AIRUS_AI_PROVIDER", "huggingface").strip().lower()
    selected_model = os.environ.get(
        "AIRUS_AI_MODEL",
        "HuggingFaceH4/zephyr-7b-beta",
    ).strip()
    result: dict[str, object] = {
        "provider_configured": False,
        "connection": "not_attempted",
        "provider": selected_provider,
        "model": selected_model if selected_provider != "none" else "none",
        "response_validation": "not_attempted",
        "latency_ms": None,
    }
    try:
        config = load_ai_config()
        if config.provider == "none":
            result["provider"] = "none"
            return result, False
        result.update(
            provider_configured=True,
            provider=config.provider,
            model=config.model,
        )
        inference = AIInference(config)
    except AIProviderError as exc:
        if "no API key is configured" in str(exc):
            return result, False
        result.update(connection="failed", response_validation="failed")
        return result, False
    except ValueError:
        result.update(connection="failed", response_validation="failed")
        return result, False

    start = perf_counter()
    try:
        response = inference.chat_json(
            "Return exactly one JSON object with the string key status set to ok. "
            "Do not include other content.",
            [{"role": "user", "content": "Connectivity check. Return {\"status\":\"ok\"}."}],
        )
        result["latency_ms"] = round((perf_counter() - start) * 1000, 1)
        if response.get("status") != "ok":
            raise AIProviderError("diagnostic response did not match expected value")
        result.update(connection="successful", response_validation="passed")
        return result, True
    except (AIProviderError, ValueError, TimeoutError):
        result["latency_ms"] = round((perf_counter() - start) * 1000, 1)
        result.update(connection="failed", response_validation="failed")
        return result, False


def main() -> int:
    result, success = run_diagnostic()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
