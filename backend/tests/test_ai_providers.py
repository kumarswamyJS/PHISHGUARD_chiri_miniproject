import json
import unittest

import httpx
from pydantic import SecretStr

from app.config import Settings
from app.services.ai_providers import GeminiVisionProvider, GroqTextProvider, ProviderFailure


class ProviderAdapterTests(unittest.TestCase):
    def settings(self, **values):
        return Settings(_env_file=None, app_env="test", groq_api_key=SecretStr("groq-secret"),
                        groq_model_text="text-model", gemini_api_key=SecretStr("gemini-secret"),
                        gemini_model_vision="vision-model", ai_max_retries=1, **values)

    def test_groq_uses_json_and_does_not_put_key_in_url(self):
        seen = {}
        def handler(request):
            seen["url"] = str(request.url)
            seen["auth"] = request.headers["authorization"]
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={"choices": [{"message": {"content": '{"findings":[]}'}}]})
        provider = GroqTextProvider(self.settings(), transport=httpx.MockTransport(handler), sleep=lambda _seconds: None)
        result = provider.analyze_text("private input", [], "message")
        self.assertEqual(result.payload, {"findings": []})
        self.assertNotIn("groq-secret", seen["url"])
        self.assertEqual(seen["auth"], "Bearer groq-secret")
        self.assertEqual(seen["body"]["response_format"]["type"], "json_object")

    def test_429_is_classified_after_bounded_attempts(self):
        calls = []
        def handler(request):
            calls.append(1)
            return httpx.Response(429)
        provider = GroqTextProvider(self.settings(), transport=httpx.MockTransport(handler))
        with self.assertRaises(ProviderFailure) as error:
            provider.analyze_text("x", [], "url")
        self.assertEqual(error.exception.kind, "rate_limited")
        self.assertEqual(len(calls), 2)

    def test_gemini_vision_transport_is_injectable_and_key_is_header_only(self):
        seen = {}
        def handler(request):
            seen["url"] = str(request.url)
            seen["key"] = request.headers.get("x-goog-api-key")
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": '{"findings":[]}'}]}}]})
        provider = GeminiVisionProvider(self.settings(), transport=httpx.MockTransport(handler))
        result = provider.analyze_image(b"image", "image/png", "Analyze safely")
        self.assertEqual(result.payload, {"findings": []})
        self.assertNotIn("gemini-secret", seen["url"])
        self.assertEqual(seen["key"], "gemini-secret")
        self.assertIn("inline_data", seen["body"]["contents"][0]["parts"][1])

    def test_unconfigured_provider_fails_closed(self):
        provider = GroqTextProvider(Settings(_env_file=None, app_env="test"))
        with self.assertRaises(ProviderFailure) as error:
            provider.analyze_text("private", [], "url")
        self.assertEqual(error.exception.kind, "unconfigured")
