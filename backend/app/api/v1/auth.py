"""Authentication endpoints matching the existing React frontend contract."""

from dataclasses import dataclass
import logging

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from app.config import Settings
from app.schemas.auth import ForgotPasswordRequest, LoginRequest, MessageResponse, RegisterRequest, ResetPasswordRequest, User
from app.services.auth_service import AuthServiceError, SupabaseAuthService
from app.services.session_csrf import SessionCSRF

logger = logging.getLogger("phishguard.auth")
router = APIRouter()


@dataclass
class AuthenticatedSession:
    user: User
    access_token: str


def request_settings(request: Request) -> Settings:
    return request.app.state.settings


def auth_service(request: Request) -> SupabaseAuthService:
    return request.app.state.auth_service


def _auth_error(exc: AuthServiceError) -> HTTPException:
    return HTTPException(status_code=exc.status_code, detail=exc.detail)


def current_session(request: Request, response: Response, settings: Settings = Depends(request_settings), service: SupabaseAuthService = Depends(auth_service)) -> AuthenticatedSession:
    access = request.cookies.get(settings.session_cookie_name, "")
    refresh = request.cookies.get(settings.session_refresh_cookie_name, "")
    if not access and not refresh:
        raise HTTPException(status_code=401, detail="Authentication is required.")
    try:
        if access:
            try:
                return AuthenticatedSession(service.current_user(access), access)
            except AuthServiceError as exc:
                if exc.status_code != 401 or not refresh:
                    raise
        user, new_access, new_refresh, expires = service.refresh(refresh)
        SessionCSRF(settings).issue_session(response, new_access, new_refresh, expires)
        return AuthenticatedSession(user, new_access)
    except AuthServiceError as exc:
        raise _auth_error(exc) from None


def csrf_check(request: Request, settings: Settings = Depends(request_settings)) -> None:
    SessionCSRF(settings).validate_csrf(request)


@router.get("/me", response_model=User)
def me(request: Request, response: Response, settings: Settings = Depends(request_settings), service: SupabaseAuthService = Depends(auth_service)):
    _ensure_csrf(request, response, settings)
    access = request.cookies.get(settings.session_cookie_name, "")
    refresh = request.cookies.get(settings.session_refresh_cookie_name, "")
    if not access and not refresh:
        return _unauthorized(request, settings)
    try:
        if access:
            try:
                return service.current_user(access)
            except AuthServiceError as exc:
                if exc.status_code != 401 or not refresh:
                    raise
        user, new_access, new_refresh, expires = service.refresh(refresh)
        SessionCSRF(settings).issue_session(response, new_access, new_refresh, expires)
        return user
    except AuthServiceError as exc:
        if exc.status_code == 401:
            return _unauthorized(request, settings)
        raise _auth_error(exc) from None


def _ensure_csrf(request: Request, response: Response, settings: Settings) -> None:
    SessionCSRF(settings).ensure_csrf_cookie(request, response)


def _unauthorized(request: Request, settings: Settings) -> JSONResponse:
    response = JSONResponse(
        status_code=401,
        content={"detail": "Authentication is required.", "code": "unauthorized", "request_id": getattr(request.state, "request_id", "unknown"), "retryable": False},
    )
    SessionCSRF(settings).ensure_csrf_cookie(request, response)
    return response


@router.post("/auth/login", response_model=User, dependencies=[Depends(csrf_check)])
def login(body: LoginRequest, response: Response, settings: Settings = Depends(request_settings), service: SupabaseAuthService = Depends(auth_service)):
    try:
        user, access, refresh, expires = service.login(body.email, body.password)
    except AuthServiceError as exc:
        raise _auth_error(exc) from None
    SessionCSRF(settings).issue_session(response, access, refresh, expires)
    return user


@router.post("/auth/register", response_model=User, dependencies=[Depends(csrf_check)])
def register(body: RegisterRequest, response: Response, settings: Settings = Depends(request_settings), service: SupabaseAuthService = Depends(auth_service)):
    try:
        user, access, refresh, expires = service.register(body.email, body.password)
    except AuthServiceError as exc:
        raise _auth_error(exc) from None
    SessionCSRF(settings).issue_session(response, access, refresh, expires)
    return user


@router.post("/auth/logout", response_model=MessageResponse, dependencies=[Depends(csrf_check)])
def logout(request: Request, response: Response, settings: Settings = Depends(request_settings), service: SupabaseAuthService = Depends(auth_service)):
    service.logout(
        request.cookies.get(settings.session_cookie_name),
        request.cookies.get(settings.session_refresh_cookie_name),
    )
    SessionCSRF(settings).clear_session(response)
    return {"message": "You have been logged out."}


@router.post("/auth/forgot-password", response_model=MessageResponse, dependencies=[Depends(csrf_check)])
def forgot_password(body: ForgotPasswordRequest, service: SupabaseAuthService = Depends(auth_service)):
    try:
        service.forgot_password(body.email)
    except AuthServiceError as exc:
        raise _auth_error(exc) from None
    return {"message": "If an account matches, password recovery instructions will be sent."}


@router.post("/auth/reset-password", response_model=MessageResponse, dependencies=[Depends(csrf_check)])
def reset_password(body: ResetPasswordRequest, service: SupabaseAuthService = Depends(auth_service)):
    try:
        service.reset_password(body.email, body.token, body.new_password)
    except AuthServiceError as exc:
        raise _auth_error(exc) from None
    return {"message": "Password reset completed. You can now log in."}
