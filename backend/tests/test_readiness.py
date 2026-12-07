import unittest
import json
from unittest.mock import patch

from app.config import Settings
from app.api.v1.health import ready, router as health_router


class ReadinessTests(unittest.TestCase):
    def get_ready(self, settings):
        self.assertIn("/ready", {route.path for route in health_router.routes})
        with patch("app.api.v1.health.get_settings", return_value=settings):
            response = ready()
        response.parsed_json = json.loads(response.body)
        return response

    def test_unconfigured_optional_integrations_are_reported_without_secrets(self):
        settings = Settings(_env_file=None, app_env="test", supabase_url="", groq_api_key="", gemini_api_key="")
        response = self.get_ready(settings)
        self.assertEqual(response.status_code, 200)
        body = response.parsed_json
        self.assertEqual(body["status"], "ready")
        self.assertEqual(body["checks"]["database"], "not_configured")
        self.assertEqual(body["checks"]["text_ai"], "not_configured")
        self.assertNotIn("secret", response.body.decode().lower())

    def test_configured_is_not_claimed_as_connected(self):
        settings = Settings(
            _env_file=None,
            app_env="test",
            supabase_url="https://db.example.invalid",
            supabase_publishable_key="public-placeholder",
            supabase_secret_key="server-placeholder",
            groq_api_key="groq-placeholder",
            groq_model_text="text-placeholder",
        )
        body = self.get_ready(settings).parsed_json
        self.assertEqual(body["checks"]["database"], "configured_unverified")
        self.assertEqual(body["checks"]["text_ai"], "configured_unverified")

    def test_production_requires_supabase_configuration_but_not_optional_ai(self):
        settings = Settings(_env_file=None, app_env="production", supabase_url="", supabase_publishable_key="")
        response = self.get_ready(settings)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.parsed_json["checks"]["application"], "not_ready")

        configured = Settings(
            _env_file=None,
            app_env="production",
            supabase_url="https://db.example.invalid",
            supabase_publishable_key="public-placeholder",
            groq_api_key="",
            gemini_api_key="",
        )
        response = self.get_ready(configured)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.parsed_json["checks"]["text_ai"], "not_configured")

