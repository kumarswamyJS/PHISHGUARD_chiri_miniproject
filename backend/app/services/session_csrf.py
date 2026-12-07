"""HttpOnly session cookies and double-submit CSRF protection."""

import secrets
from hmac import compare_digest

from fastapi import HTTPException, Request, Response

from app.config import Settings


class SessionCSRF:
    def __init__(self, settings: Settings):
        self.settings = settings

    def _cookie_options(self) -> dict:
        options = {
            "secure": self.settings.session_cookie_secure,
            "samesite": self.settings.session_cookie_samesite,
            "path": "/",
        }
        if self.settings.session_cookie_domain:
            options["domain"] = self.settings.session_cookie_domain
        return options

    def ensure_csrf_cookie(self, request: Request, response: Response) -> str:
        existing = request.cookies.get(self.settings.csrf_cookie_name)
        token = existing or secrets.token_urlsafe(32)
        if not existing:
            response.set_cookie(
                self.settings.csrf_cookie_name,
                token,
                httponly=False,
                max_age=self.settings.session_refresh_max_age_seconds,
                **self._cookie_options(),
            )
        return token

    def validate_csrf(self, request: Request) -> None:
        cookie = request.cookies.get(self.settings.csrf_cookie_name, "")
        header = request.headers.get(self.settings.csrf_header_name, "")
        if not cookie or not header or not compare_digest(cookie, header):
            raise HTTPException(status_code=403, detail="CSRF validation failed")

    def issue_session(self, response: Response, access_token: str, refresh_token: str, expires_in: int) -> None:
        options = self._cookie_options()
        response.set_cookie(
            self.settings.session_cookie_name,
            access_token,
            httponly=True,
            max_age=max(60, min(int(expires_in), 86_400)),
            **options,
        )
        response.set_cookie(
            self.settings.session_refresh_cookie_name,
            refresh_token,
            httponly=True,
            max_age=self.settings.session_refresh_max_age_seconds,
            **options,
        )

    def clear_session(self, response: Response) -> None:
        options = self._cookie_options()
        for name, httponly in (
            (self.settings.session_cookie_name, True),
            (self.settings.session_refresh_cookie_name, True),
            (self.settings.csrf_cookie_name, False),
        ):
            response.delete_cookie(name, httponly=httponly, **options)


def require_csrf(request: Request, settings: Settings) -> None:
    SessionCSRF(settings).validate_csrf(request)
