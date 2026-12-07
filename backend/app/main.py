"""FastAPI application factory and operational middleware."""

import logging
import time
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.router import build_router
from app.config import Settings, get_settings
from app.logging_config import configure_logging
from app.services.auth_service import SupabaseAuthService
from app.services.db_service import SupabaseDatabaseService

logger = logging.getLogger("phishguard.request")


class RequestContextMiddleware:
    """Pure ASGI middleware avoids buffering request bodies or query strings."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = str(uuid4())
        scope.setdefault("state", {})["request_id"] = request_id
        started = time.perf_counter()
        status_code = 500

        async def send_with_request_id(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode("ascii")))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        finally:
            route = scope.get("route")
            logger.info(
                "request_complete",
                extra={
                    "request_id": request_id,
                    "method": scope.get("method", ""),
                    "route": getattr(route, "path", "unmatched"),
                    "status_code": status_code,
                    "duration_ms": round((time.perf_counter() - started) * 1000, 2),
                    "event": "request_complete",
                },
            )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level, settings.log_format)
    application = FastAPI(title=settings.app_name, version="0.1.0")
    application.state.settings = settings
    application.state.auth_service = SupabaseAuthService(settings)
    application.state.db_service = SupabaseDatabaseService(settings)

    if settings.trusted_host_list:
        application.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.trusted_host_list)
    if settings.app_origin_list:
        application.add_middleware(
            CORSMiddleware,
            allow_origins=settings.app_origin_list,
            allow_credentials=True,
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=["Content-Type", settings.csrf_header_name, "X-Request-ID"],
        )

    application.add_middleware(RequestContextMiddleware)

    @application.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        request_id = getattr(request.state, "request_id", "unknown")
        safe_details = {
            400: ("invalid_request", "Request could not be completed.", False),
            401: ("unauthorized", "Authentication is required.", False),
            403: ("forbidden", "This request is not allowed.", False),
            404: ("not_found", "Resource not found.", False),
            409: ("conflict", "The request conflicts with the current account state.", False),
            413: ("payload_too_large", "Request payload is too large.", False),
            415: ("unsupported_media_type", "This media type is not supported.", False),
            429: ("rate_limited", "Too many requests. Please try again later.", True),
            503: ("service_unavailable", "The service is temporarily unavailable.", True),
            504: ("upstream_timeout", "A required service did not respond in time.", True),
        }
        code, detail, retryable = safe_details.get(
            exc.status_code, ("http_error", "Request could not be completed.", False)
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": detail, "code": code, "request_id": request_id, "retryable": retryable},
            headers=getattr(exc, "headers", None),
        )

    @application.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={
                "detail": "Request validation failed.",
                "code": "validation_error",
                "request_id": getattr(request.state, "request_id", "unknown"),
                "retryable": False,
            },
        )

    @application.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        # Log only exception class, never its message or traceback (which may
        # contain submitted content, provider payloads, or credentials).
        logger.error(
            "request_failed",
            extra={
                "request_id": getattr(request.state, "request_id", "unknown"),
                "event": "request_failed",
                "error_code": type(exc).__name__,
            },
        )
        return JSONResponse(
            status_code=500,
            content={
                "detail": "An unexpected error occurred.",
                "code": "internal_error",
                "request_id": getattr(request.state, "request_id", "unknown"),
                "retryable": False,
            },
        )

    application.include_router(build_router(settings.api_prefix))
    return application


app = create_app()
