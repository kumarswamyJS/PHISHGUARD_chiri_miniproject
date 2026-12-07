import json
import unittest
from datetime import datetime, timezone

import httpx

from app.config import Settings
from app.schemas.history import ReportRecord
from app.services.db_service import SupabaseDatabaseService


class HistoryOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings(
            _env_file=None,
            app_env="test",
            supabase_url="https://project.example.test",
            supabase_publishable_key="publishable-key",
            report_retention_days=90,
        )

    def test_history_query_is_scoped_to_session_user_and_uses_user_jwt(self):
        def handler(request):
            self.assertEqual(request.url.params["user_id"], "eq.user-a")
            self.assertEqual(request.headers["Authorization"], "Bearer user-jwt-a")
            self.assertEqual(request.headers["apikey"], "publishable-key")
            return httpx.Response(200, json=[{
                "id": "report-1", "analysis_type": "url", "classification": "inconclusive",
                "risk_level": "inconclusive", "model_version": "rules-v1",
                "summary": {"top_features": ["suspicious host"]}, "created_at": "2026-12-01T00:00:00Z",
            }])
        service = SupabaseDatabaseService(self.settings, httpx.Client(transport=httpx.MockTransport(handler)))
        rows = service.list_history("user-a", "user-jwt-a")
        self.assertEqual(rows[0].id, "report-1")
        self.assertEqual(rows[0].created_at, int(datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()))

    def test_delete_includes_report_and_owner_filters(self):
        def handler(request):
            self.assertEqual(request.method, "DELETE")
            self.assertEqual(request.url.params["id"], "eq.00000000-0000-0000-0000-000000000001")
            self.assertEqual(request.url.params["user_id"], "eq.user-b")
            return httpx.Response(200, json=[])
        service = SupabaseDatabaseService(self.settings, httpx.Client(transport=httpx.MockTransport(handler)))
        # An empty representation means this user owns no matching row; callers return 404.
        self.assertFalse(service.delete_history("00000000-0000-0000-0000-000000000001", "user-b", "user-jwt-b"))

    def test_report_persistence_has_no_raw_input_fields_and_scopes_owner(self):
        def handler(request):
            self.assertEqual(request.method, "POST")
            payload = json.loads(request.content)
            self.assertEqual(payload["user_id"], "user-c")
            self.assertNotIn("user_id", request.url.params)  # INSERT ownership is enforced by JWT + RLS WITH CHECK.
            self.assertNotIn("url", payload)
            self.assertNotIn("text", payload)
            self.assertNotIn("screenshot", payload)
            self.assertEqual(request.headers["Authorization"], "Bearer user-jwt-c")
            return httpx.Response(201, json=[{"id": "new-report-id"}])
        service = SupabaseDatabaseService(self.settings, httpx.Client(transport=httpx.MockTransport(handler)))
        report = ReportRecord(analysis_type="message", classification="inconclusive", risk_level="inconclusive", created_at=1_797_091_200)
        self.assertEqual(service.save_report("user-c", "user-jwt-c", report), "new-report-id")

