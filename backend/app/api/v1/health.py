"""Liveness and readiness endpoints."""

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app.config import Settings, get_settings

router = APIRouter()


@router.get("/health", include_in_schema=False)
def health() -> dict[str, str]:
    """Process liveness only; deliberately performs no dependency calls."""
    return {"status": "ok"}


def readiness_snapshot(settings: Settings) -> tuple[bool, dict[str, str]]:
    """Report configuration presence without exposing values or probing services."""
    supabase_values = (settings.supabase_url, settings.supabase_publishable_key)
    supabase_configured = all(supabase_values)
    supabase_partial = any(supabase_values)
    text_configured = bool(settings.groq_api_key.get_secret_value() and settings.groq_model_text)
    text_partial = bool(settings.groq_api_key.get_secret_value() or settings.groq_model_text)
    vision_configured = bool(settings.gemini_api_key.get_secret_value() and settings.gemini_model_vision)
    vision_partial = bool(settings.gemini_api_key.get_secret_value() or settings.gemini_model_vision)
    checks = {
        "application": "ready",
        "database": "configured_unverified" if supabase_configured else "partially_configured" if supabase_partial else "not_configured",
        "authentication": "configured_unverified" if supabase_configured else "partially_configured" if supabase_partial else "not_configured",
        "text_ai": "configured_unverified" if text_configured else "partially_configured" if text_partial else "not_configured",
        "vision_ai": "configured_unverified" if vision_configured else "partially_configured" if vision_partial else "not_configured",
    }
    # Production auth/history depends on Supabase configuration. AI providers
    # remain optional. This checks configuration only, not connectivity.
    is_ready = settings.app_env != "production" or supabase_configured
    if not is_ready:
        checks["application"] = "not_ready"
    return is_ready, checks


@router.get("/ready")
def ready():
    settings = get_settings()
    is_ready, checks = readiness_snapshot(settings)
    body = {"status": "ready" if is_ready else "not_ready", "checks": checks}
    return JSONResponse(status_code=200 if is_ready else 503, content=body)
