"""Supabase Auth REST adapter. Tokens and request payloads are never logged."""

from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from app.config import Settings
from app.schemas.auth import User


@dataclass
class AuthServiceError(Exception):
    status_code: int
    code: str
    detail: str
    retryable: bool = False


class SupabaseAuthService:
    def __init__(self, settings: Settings, client: httpx.Client | None = None):
        self.settings = settings
        timeout = httpx.Timeout(
            connect=settings.supabase_connect_timeout_seconds,
            read=settings.supabase_read_timeout_seconds,
            write=settings.supabase_read_timeout_seconds,
            pool=settings.supabase_connect_timeout_seconds,
        )
        self.client = client or httpx.Client(timeout=timeout)

    @property
    def configured(self) -> bool:
        return bool(self.settings.supabase_url and self.settings.supabase_publishable_key)

    def _request(self, method: str, path: str, *, body: dict | None = None, access_token: str | None = None) -> dict[str, Any]:
        if not self.configured:
            raise AuthServiceError(503, "auth_not_configured", "Authentication service is not configured.", True)
        headers = {"apikey": self.settings.supabase_publishable_key, "Content-Type": "application/json"}
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        try:
            response = self.client.request(
                method,
                self.settings.supabase_url.rstrip("/") + "/auth/v1" + path,
                json=body,
                headers=headers,
            )
        except httpx.TimeoutException:
            raise AuthServiceError(503, "auth_timeout", "Authentication service did not respond in time.", True) from None
        except httpx.HTTPError:
            raise AuthServiceError(503, "auth_unavailable", "Authentication service is temporarily unavailable.", True) from None
        try:
            payload = response.json() if response.content else {}
        except ValueError:
            payload = {}
        if response.is_success:
            return payload if isinstance(payload, dict) else {}
        if response.status_code == 429 or response.status_code >= 500:
            raise AuthServiceError(503, "auth_unavailable", "Authentication service is temporarily unavailable.", True)
        if response.status_code == 401:
            raise AuthServiceError(401, "unauthorized", "Email or password was not accepted.")
        if response.status_code == 400 and "grant_type=password" in path:
            raise AuthServiceError(401, "unauthorized", "Email or password was not accepted.")
        if response.status_code == 400 and "grant_type=refresh_token" in path:
            raise AuthServiceError(401, "unauthorized", "Your session has expired. Please sign in again.")
        if response.status_code == 409:
            raise AuthServiceError(409, "account_conflict", "This account could not be created.")
        if response.status_code == 400 and path == "/signup":
            raise AuthServiceError(400, "registration_rejected", "Registration could not be completed.")
        raise AuthServiceError(400, "auth_request_rejected", "Authentication request could not be completed.")

    @staticmethod
    def _session(payload: dict) -> tuple[User, str, str, int]:
        user = payload.get("user")
        if not isinstance(user, dict) or not payload.get("access_token") or not payload.get("refresh_token"):
            raise AuthServiceError(403, "email_confirmation_required", "Check your email to confirm your account before signing in.")
        try:
            return (
                User.from_supabase(user),
                str(payload["access_token"]),
                str(payload["refresh_token"]),
                int(payload.get("expires_in", 3600)),
            )
        except (KeyError, TypeError, ValueError):
            raise AuthServiceError(503, "auth_response_invalid", "Authentication service returned an invalid response.", True) from None

    def login(self, email: str, password: str) -> tuple[User, str, str, int]:
        payload = self._request("POST", "/token?grant_type=password", body={"email": email, "password": password})
        return self._session(payload)

    def register(self, email: str, password: str) -> tuple[User, str, str, int]:
        body: dict[str, Any] = {"email": email, "password": password}
        redirect = "?" + urlencode({"redirect_to": self.settings.auth_redirect_url}) if self.settings.auth_redirect_url else ""
        payload = self._request("POST", "/signup" + redirect, body=body)
        return self._session(payload)

    def current_user(self, access_token: str) -> User:
        payload = self._request("GET", "/user", access_token=access_token)
        try:
            return User.from_supabase(payload)
        except (KeyError, TypeError, ValueError):
            raise AuthServiceError(503, "auth_response_invalid", "Authentication service returned an invalid response.", True) from None

    def refresh(self, refresh_token: str) -> tuple[User, str, str, int]:
        payload = self._request("POST", "/token?grant_type=refresh_token", body={"refresh_token": refresh_token})
        return self._session(payload)

    def logout(self, access_token: str | None, refresh_token: str | None = None) -> None:
        if not self.configured:
            return
        token = access_token
        if token:
            try:
                self._request("POST", "/logout", access_token=token)
                return
            except AuthServiceError as exc:
                if exc.status_code != 401:
                    return
        if refresh_token:
            try:
                _, token, _, _ = self.refresh(refresh_token)
                self._request("POST", "/logout", access_token=token)
            except AuthServiceError:
                # Cookies are cleared locally even if remote revocation is unavailable.
                pass

    def forgot_password(self, email: str) -> None:
        body: dict[str, Any] = {"email": email}
        redirect = "?" + urlencode({"redirect_to": self.settings.auth_redirect_url}) if self.settings.auth_redirect_url else ""
        try:
            self._request("POST", "/recover" + redirect, body=body)
        except AuthServiceError as exc:
            if exc.status_code >= 500:
                raise
            if exc.status_code in {401, 403}:
                raise AuthServiceError(503, "auth_unavailable", "Authentication service is temporarily unavailable.", True) from None
            # Keep unknown-account and provider validation responses identical.

    def reset_password(self, email: str, token: str, new_password: str) -> None:
        verified = self._request("POST", "/verify", body={"token_hash": token, "type": "recovery"})
        access_token = verified.get("access_token")
        user = verified.get("user") or {}
        if not access_token or str(user.get("email", "")).lower() != email.lower():
            raise AuthServiceError(400, "invalid_reset_token", "Password reset link is invalid or expired.")
        self._request("PUT", "/user", body={"password": new_password}, access_token=str(access_token))
