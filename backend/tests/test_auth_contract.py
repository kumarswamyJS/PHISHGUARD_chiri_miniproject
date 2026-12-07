import json
import unittest
from datetime import datetime, timezone

import httpx
from pydantic import ValidationError

from app.config import Settings
from app.api.v1.auth import router as auth_router
from app.api.v1.history import router as history_router
from app.api.v1.routes import router as v1_router
from app.api.router import build_router
from app.schemas.auth import LoginRequest, RegisterRequest, ResetPasswordRequest, User
from app.schemas.history import ReportRecord
from app.services.auth_service import AuthServiceError, SupabaseAuthService


class AuthContractTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings(
            _env_file=None,
            app_env="test",
            supabase_url="https://project.example.test",
            supabase_publishable_key="publishable-test-key",
        )

    def test_existing_auth_paths_are_mounted(self):
        paths = {route.path for route in auth_router.routes}
        for route in history_router.routes:
            path = route.path
            paths.add(path if path == "/history" or path.startswith("/history/") else "/history" + path)
        paths.update(route.path for route in v1_router.routes if getattr(route, "path", None))
        prefixed = build_router("/api/v1")
        self.assertEqual(prefixed.routes[1].include_context.prefix, "/api/v1")
        expected = {
            "/api/v1/me",
            "/api/v1/auth/login",
            "/api/v1/auth/register",
            "/api/v1/auth/logout",
            "/api/v1/auth/forgot-password",
            "/api/v1/auth/reset-password",
            "/api/v1/history",
            "/api/v1/history/{id}",
        }
        normalized = {"/api/v1" + path for path in paths}
        self.assertTrue(expected.issubset(normalized), expected - normalized)

    def test_password_and_email_constraints(self):
        with self.assertRaises(ValidationError):
            RegisterRequest(email="person@example.com", password="short")
        with self.assertRaises(ValidationError):
            RegisterRequest(email="not-an-email", password="a-long-enough-password")
        self.assertEqual(LoginRequest(email=" Person@Example.com ", password="x").email, "person@example.com")
        with self.assertRaises(ValidationError):
            ResetPasswordRequest(email="person@example.com", token="short", new_password="a-long-enough-password")

    def test_login_maps_supabase_session_and_normalizes_timestamp(self):
        created = "2026-12-01T00:00:00Z"
        def handler(request):
            self.assertEqual(request.url.path, "/auth/v1/token")
            self.assertEqual(request.url.params["grant_type"], "password")
            self.assertEqual(json.loads(request.content), {"email": "person@example.com", "password": "password-value"})
            return httpx.Response(200, json={
                "access_token": "access-value", "refresh_token": "refresh-value", "expires_in": 3600,
                "user": {"id": "user-1", "email": "person@example.com", "created_at": created},
            })
        client = httpx.Client(transport=httpx.MockTransport(handler))
        user, access, refresh, expires = SupabaseAuthService(self.settings, client).login("person@example.com", "password-value")
        self.assertEqual(user.id, "user-1")
        self.assertEqual(user.created_at, int(datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()))
        self.assertEqual((access, refresh, expires), ("access-value", "refresh-value", 3600))

    def test_forgot_password_suppresses_account_enumeration(self):
        def handler(request):
            return httpx.Response(400, json={"message": "User not found"})
        client = httpx.Client(transport=httpx.MockTransport(handler))
        service = SupabaseAuthService(self.settings, client)
        self.assertIsNone(service.forgot_password("person@example.com"))

    def test_password_reset_verifies_email_before_updating_password(self):
        seen = []
        def handler(request):
            seen.append((request.method, request.url.path, request.headers.get("authorization")))
            if request.url.path.endswith("/verify"):
                self.assertEqual(json.loads(request.content), {"token_hash": "r" * 40, "type": "recovery"})
                return httpx.Response(200, json={"access_token": "recovery-access", "user": {"email": "person@example.com"}})
            self.assertEqual(request.method, "PUT")
            self.assertEqual(request.headers["authorization"], "Bearer recovery-access")
            self.assertEqual(json.loads(request.content), {"password": "new-long-password"})
            return httpx.Response(200, json={})
        service = SupabaseAuthService(self.settings, httpx.Client(transport=httpx.MockTransport(handler)))
        service.reset_password("person@example.com", "r" * 40, "new-long-password")
        self.assertEqual(len(seen), 2)

    def test_password_reset_rejects_email_mismatch(self):
        def handler(request):
            return httpx.Response(200, json={"access_token": "recovery-access", "user": {"email": "other@example.com"}})
        service = SupabaseAuthService(self.settings, httpx.Client(transport=httpx.MockTransport(handler)))
        with self.assertRaises(AuthServiceError):
            service.reset_password("person@example.com", "r" * 40, "new-long-password")

    def test_logout_refreshes_expired_access_before_revocation(self):
        calls = []
        def handler(request):
            calls.append((request.url.path, request.url.params.get("grant_type"), request.headers.get("authorization")))
            if request.url.path.endswith("/logout") and request.headers.get("authorization") == "Bearer expired-access":
                return httpx.Response(401, json={"message": "expired"})
            if request.url.path.endswith("/token"):
                return httpx.Response(200, json={
                    "access_token": "renewed-access", "refresh_token": "rotated-refresh", "expires_in": 3600,
                    "user": {"id": "user-1", "email": "person@example.com", "created_at": "2026-12-01T00:00:00Z"},
                })
            return httpx.Response(204)
        service = SupabaseAuthService(self.settings, httpx.Client(transport=httpx.MockTransport(handler)))
        service.logout("expired-access", "refresh-value")
        self.assertEqual(calls[-1], ("/auth/v1/logout", None, "Bearer renewed-access"))

    def test_invalid_password_login_does_not_return_provider_payload(self):
        def handler(request):
            return httpx.Response(400, json={"message": "provider detail with private data"})
        service = SupabaseAuthService(self.settings, httpx.Client(transport=httpx.MockTransport(handler)))
        with self.assertRaises(AuthServiceError) as context:
            service.login("person@example.com", "wrong-password")
        self.assertEqual(context.exception.status_code, 401)
        self.assertNotIn("private data", str(context.exception))

    def test_report_schema_rejects_raw_input_persistence(self):
        with self.assertRaises(ValidationError):
            ReportRecord(
                analysis_type="url", classification="inconclusive", risk_level="inconclusive",
                report_data={"evidence": [{"url": "https://private.example"}]},
            )

