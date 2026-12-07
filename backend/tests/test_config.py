import unittest

from pydantic import ValidationError

from app.config import Settings
from app.schemas.errors import ErrorEnvelope


class ConfigTests(unittest.TestCase):
    def test_safe_defaults_and_frontend_csrf_names(self):
        settings = Settings(_env_file=None)
        self.assertEqual(settings.api_prefix, "/api/v1")
        self.assertEqual(settings.csrf_cookie_name, "phishguard_csrf")
        self.assertEqual(settings.csrf_header_name, "X-CSRF-Token")
        self.assertEqual(settings.max_upload_bytes, 8_388_608)
        self.assertEqual(settings.max_text_chars, 20_000)

    def test_origins_and_hosts_parse_as_comma_separated_values(self):
        settings = Settings(_env_file=None, app_origins="https://app.example, http://localhost:5173", trusted_hosts="app.example,localhost")
        self.assertEqual(settings.app_origin_list, ["https://app.example", "http://localhost:5173"])
        self.assertEqual(settings.trusted_host_list, ["app.example", "localhost"])

    def test_invalid_api_prefix_and_unsafe_cookie_configuration_are_rejected(self):
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, api_prefix="api/v1")
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, session_cookie_samesite="none", session_cookie_secure=False)

    def test_risk_ruleset_defaults_and_threshold_order_are_validated(self):
        settings = Settings(_env_file=None)
        self.assertEqual(settings.risk_ruleset_version, "evidence-points-v1")
        self.assertEqual((settings.risk_band_guarded_min, settings.risk_band_medium_min,
                          settings.risk_band_high_min, settings.risk_band_critical_min), (20, 40, 60, 80))
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, risk_ruleset_version="bad version")
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, risk_band_guarded_min=40, risk_band_medium_min=30)

    def test_error_envelope_has_compatibility_and_correlation_fields(self):
        error = ErrorEnvelope(detail="Request failed.", code="request_failed", request_id="req-123", retryable=False)
        self.assertEqual(error.model_dump(), {
            "detail": "Request failed.", "code": "request_failed", "request_id": "req-123", "retryable": False
        })

