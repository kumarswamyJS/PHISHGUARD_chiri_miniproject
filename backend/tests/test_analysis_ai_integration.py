import unittest
from unittest.mock import patch

from app.api.v1.analysis import analyze_message, analyze_url
from app.api.v1.auth import AuthenticatedSession
from app.config import Settings
from app.schemas.analysis import MessageAnalysisRequest, URLAnalysisRequest
from app.schemas.auth import User
from app.services.ai_providers import ProviderFailure, ProviderResult


class FakeDatabase:
    def __init__(self): self.saved = []
    def save_report(self, user_id, access_token, record):
        self.saved.append(record)
        return record.id


class AnalysisAIIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.session = AuthenticatedSession(User(id="u1", email="u@example.test", created_at=1), "jwt")
        self.db = FakeDatabase()
        self.settings = Settings(_env_file=None, app_env="test")

    def test_provider_failure_keeps_deterministic_or_inconclusive_result(self):
        with patch("app.api.v1.analysis.GroqTextProvider.analyze_text", side_effect=ProviderFailure("rate_limited")):
            report = analyze_message(MessageAnalysisRequest(text="Urgent: verify your password"), self.session, self.db, self.settings)
        self.assertEqual(report.risk_score, 30)
        self.assertTrue(any("rate limited" in item for item in report.limitations))
        saved = str(self.db.saved[0].model_dump())
        self.assertNotIn("Urgent: verify", saved)

    def test_validated_provider_candidate_never_changes_risk_score(self):
        payload = {"findings": [{"category": "unencrypted_scheme", "interpretation": "The URL warrants careful review."}]}
        with patch("app.api.v1.analysis.GroqTextProvider.analyze_text", return_value=ProviderResult("groq", "mock", payload)):
            report = analyze_url(URLAnalysisRequest(url="http://example.test"), self.session, self.db, self.settings)
        self.assertEqual(report.risk_score, 8)
        self.assertEqual(report.scanner_metadata["ai_status"], "enriched")
        ai = [item for item in report.evidence if item.source == "groq_interpretation"]
        self.assertEqual(len(ai), 1)
        self.assertEqual(ai[0].points, 0)
        self.assertNotIn("http://example.test", str(self.db.saved[0].model_dump()))

    def test_no_findings_skips_provider_and_remains_inconclusive(self):
        with patch("app.api.v1.analysis.GroqTextProvider.analyze_text") as call:
            report = analyze_url(URLAnalysisRequest(url="https://example.test"), self.session, self.db, self.settings)
        call.assert_not_called()
        self.assertEqual(report.risk_level, "inconclusive")
        self.assertIsNone(report.risk_score)
