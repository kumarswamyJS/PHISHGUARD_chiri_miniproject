import unittest

from fastapi import HTTPException, Request, Response

from app.config import Settings
from app.api.v1.auth import me
from app.services.auth_service import SupabaseAuthService
from app.services.session_csrf import SessionCSRF


def make_request(cookie: str = "", header: str = "") -> Request:
    headers = []
    if cookie:
        headers.append((b"cookie", cookie.encode()))
    if header:
        headers.append((b"x-csrf-token", header.encode()))
    scope = {
        "type": "http", "method": "POST", "path": "/api/v1/example", "raw_path": b"/api/v1/example",
        "query_string": b"", "headers": headers, "scheme": "https", "server": ("example.test", 443),
        "client": ("127.0.0.1", 1234), "http_version": "1.1", "asgi": {"version": "3.0"}, "state": {},
    }
    return Request(scope)


class CsrfAndSessionTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings(_env_file=None, app_env="test", session_cookie_secure=True)
        self.cookies = SessionCSRF(self.settings)

    def test_csrf_requires_matching_cookie_and_header(self):
        self.cookies.validate_csrf(make_request("phishguard_csrf=token-1", "token-1"))
        with self.assertRaises(HTTPException) as context:
            self.cookies.validate_csrf(make_request("phishguard_csrf=token-1", "token-2"))
        self.assertEqual(context.exception.status_code, 403)
        with self.assertRaises(HTTPException):
            self.cookies.validate_csrf(make_request())

    def test_session_cookies_are_httponly_and_csrf_cookie_is_script_readable(self):
        response = Response()
        self.cookies.issue_session(response, "access-token", "refresh-token", 3600)
        headers = response.headers.getlist("set-cookie")
        access = next(value for value in headers if value.startswith("phishguard_session="))
        refresh = next(value for value in headers if value.startswith("phishguard_refresh="))
        self.assertIn("httponly", access.lower())
        self.assertIn("httponly", refresh.lower())
        self.assertIn("secure", access.lower())
        csrf_response = Response()
        self.cookies.ensure_csrf_cookie(make_request(), csrf_response)
        csrf = csrf_response.headers.getlist("set-cookie")[0]
        self.assertIn("phishguard_csrf=", csrf)
        self.assertNotIn("httponly", csrf.lower())

    def test_clear_session_clears_all_cookies(self):
        response = Response()
        self.cookies.clear_session(response)
        headers = response.headers.getlist("set-cookie")
        self.assertEqual(len(headers), 3)
        self.assertTrue(all("max-age=0" in value.lower() for value in headers))

    def test_unauthenticated_me_seeds_csrf_cookie_and_returns_401(self):
        settings = Settings(_env_file=None, app_env="test")
        response = me(make_request(), Response(), settings, SupabaseAuthService(settings, client=object()))
        self.assertEqual(response.status_code, 401)
        cookie = response.headers.get("set-cookie", "")
        self.assertIn("phishguard_csrf=", cookie)

