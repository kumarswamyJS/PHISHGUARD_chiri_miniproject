"""Versioned routes. Feature endpoints are intentionally added in later stages."""

from fastapi import APIRouter

from app.api.v1.analysis import router as analysis_router
from app.api.v1.auth import router as auth_router
from app.api.v1.history import router as history_router

router = APIRouter()
router.include_router(auth_router, tags=["auth"])
router.include_router(history_router, tags=["history"])
router.include_router(analysis_router, tags=["analysis"])


@router.get("/")
def version_info() -> dict[str, str]:
    return {"service": "phishguard-api", "api_version": "v1", "status": "skeleton"}


