"""Root API router."""

from fastapi import APIRouter

from app.api.v1.health import router as health_router
from app.api.v1.routes import router as v1_router

def build_router(api_prefix: str = "/api/v1") -> APIRouter:
    router = APIRouter()
    router.include_router(health_router, tags=["operations"])
    router.include_router(v1_router, prefix=api_prefix, tags=["v1"])
    return router
