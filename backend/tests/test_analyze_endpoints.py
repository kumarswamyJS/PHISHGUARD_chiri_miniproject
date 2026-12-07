import unittest

from app.api.v1.analysis import analyze_message, analyze_url, router
from app.api.v1.auth import AuthenticatedSession
from app.schemas.analysis import MessageAnalysisRequest, URLAnalysisRequest
from app.schemas.auth import User


class FakeDatabase:
    def __init__(self):
        self.saved = []

    def save_report(self, user_id, access_token, record):
        self.saved.append((user_id, access_token, record))
        return record.id


class AnalyzeEndpointTests(unittest.TestCase):
    def setUp(self):
        self.session = AuthenticatedSession(User(id="user-1", email="user@example.test", created_at=1), "jwt-user-1")
        self.database = FakeDatabase()

    def test_routes_require_authenticated_session_and_csrf_dependency(self):
        methods = {route.path: route for route in router.routes}
        for path in ("/analyze/url", "/analyze/message"):
            route = methods[path]
            dependency_names = {dependency.call.__name__ for dependency in route.dependant.dependencies}
            self.assertIn("current_session", dependency_names)
            self.assertIn("csrf_check", dependency_names)

    def test_url_analysis_persists_only_sanitized_report_and_returns_compatible_shape(self):
        submitted = "http://paypal.example.test/login?token=private-token"
        result = analyze_url(URLAnalysisRequest(url=submitted), self.session, self.database)
        user_id, token, record = self.database.saved[0]
        self.assertEqual((user_id, token), ("user-1", "jwt-user-1"))
        self.assertEqual(result.analysis_id, record.id)
        self.assertEqual(result.type, "url")
        self.assertEqual(result.model_version, "deterministic-v1")
        self.assertEqual(result.created_at.__class__, int)
        persisted = str(record.model_dump())
        self.assertNotIn("paypal.example.test", persisted)
        self.assertNotIn("private-token", persisted)
        self.assertNotIn("http://", persisted)

    def test_message_analysis_does_not_echo_or_persist_submitted_body(self):
        submitted = "Urgent, verify your password at https://login.example.test?token=secret-value"
        result = analyze_message(MessageAnalysisRequest(text=submitted), self.session, self.database)
        self.assertEqual(result.type, "message")
        self.assertNotIn(submitted, str(result.model_dump()))
        self.assertNotIn("secret-value", str(self.database.saved[0][2].model_dump()))
        self.assertTrue(result.limitations)

