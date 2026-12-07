"""Authenticated report history endpoints."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.api.v1.auth import AuthenticatedSession, current_session, csrf_check
from app.schemas.history import HistoryItem
from app.services.db_service import DatabaseServiceError, SupabaseDatabaseService

router = APIRouter(prefix="/history")


def db_service(request: Request) -> SupabaseDatabaseService:
    return request.app.state.db_service


@router.get("", response_model=list[HistoryItem])
def list_history(
    limit: int = Query(default=100, ge=1, le=100),
    session: AuthenticatedSession = Depends(current_session),
    database: SupabaseDatabaseService = Depends(db_service),
):
    try:
        return database.list_history(session.user.id, session.access_token, limit)
    except DatabaseServiceError:
        raise HTTPException(status_code=503, detail="History service is temporarily unavailable.") from None


@router.delete("/{id}", status_code=204, dependencies=[Depends(csrf_check)])
def delete_history(
    id: UUID,
    session: AuthenticatedSession = Depends(current_session),
    database: SupabaseDatabaseService = Depends(db_service),
):
    try:
        deleted = database.delete_history(str(id), session.user.id, session.access_token)
    except DatabaseServiceError:
        raise HTTPException(status_code=503, detail="History service is temporarily unavailable.") from None
    if not deleted:
        raise HTTPException(status_code=404, detail="History item not found.")
    return None
