"""User-scoped Supabase PostgREST persistence for report history."""

from datetime import datetime, timezone

import httpx

from app.config import Settings
from app.schemas.history import HistoryItem, ReportRecord


class DatabaseServiceError(Exception):
    pass


class SupabaseDatabaseService:
    def __init__(self, settings: Settings, client: httpx.Client | None = None):
        self.settings = settings
        self.client = client or httpx.Client(
            timeout=httpx.Timeout(
                connect=settings.supabase_connect_timeout_seconds,
                read=settings.supabase_read_timeout_seconds,
                write=settings.supabase_read_timeout_seconds,
                pool=settings.supabase_connect_timeout_seconds,
            )
        )

    @property
    def configured(self) -> bool:
        return bool(self.settings.supabase_url and self.settings.supabase_publishable_key)

    def _request(self, method: str, path: str, user_id: str, user_access_token: str, *, body=None, params=None, prefer=None):
        if not self.configured or not user_access_token:
            raise DatabaseServiceError("Database service is not configured.")
        headers = {
            "apikey": self.settings.supabase_publishable_key,
            "Authorization": f"Bearer {user_access_token}",
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        if prefer:
            headers["Prefer"] = prefer
        try:
            response = self.client.request(
                method,
                self.settings.supabase_url.rstrip("/") + "/rest/v1/" + path,
                json=body,
                params={
                    **(params or {}),
                    **({"user_id": f"eq.{user_id}"} if method.upper() in {"GET", "DELETE", "PATCH"} else {}),
                },
                headers=headers,
            )
        except httpx.HTTPError:
            raise DatabaseServiceError("Database service is temporarily unavailable.") from None
        if not response.is_success:
            raise DatabaseServiceError("Database operation could not be completed.")
        return response

    @staticmethod
    def _unix_seconds(value) -> int:
        if isinstance(value, (int, float)):
            return int(value)
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp())

    def list_history(self, user_id: str, user_access_token: str, limit: int = 100) -> list[HistoryItem]:
        limit = max(1, min(limit, 100))
        now = datetime.now(timezone.utc).isoformat()
        response = self._request(
            "GET",
            "analysis_reports",
            user_id,
            user_access_token,
            params={"select": "id,analysis_type,classification,risk_level,model_version,summary,created_at", "order": "created_at.desc", "limit": str(limit), "expires_at": f"gt.{now}"},
        )
        try:
            rows = response.json()
            return [
                HistoryItem(
                    id=str(row["id"]),
                    analysis_type=row["analysis_type"],
                    classification=row["classification"],
                    risk_level=row["risk_level"],
                    model_version=row.get("model_version") or "",
                    summary=row.get("summary") or {},
                    created_at=self._unix_seconds(row["created_at"]),
                )
                for row in rows
            ]
        except (ValueError, KeyError, TypeError):
            raise DatabaseServiceError("Database returned an invalid history response.") from None

    def save_report(self, user_id: str, user_access_token: str, report: ReportRecord) -> str:
        now = report.created_at or int(datetime.now(timezone.utc).timestamp())
        body = {
            "user_id": user_id,
            "analysis_type": report.analysis_type,
            "classification": report.classification,
            "risk_level": report.risk_level,
            "risk_score": report.risk_score,
            "model_version": report.model_version,
            "summary": report.summary.model_dump(exclude_none=True),
            "report_data": report.report_data,
            "report_schema_version": report.report_schema_version,
            "created_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
            "expires_at": datetime.fromtimestamp(now + self.settings.report_retention_days * 86400, timezone.utc).isoformat(),
        }
        if report.id:
            body["id"] = report.id
        response = self._request(
            "POST", "analysis_reports", user_id, user_access_token,
            body=body, params={"select": "id"}, prefer="return=representation",
        )
        try:
            return str(response.json()[0]["id"])
        except (ValueError, KeyError, IndexError, TypeError):
            raise DatabaseServiceError("Database returned an invalid create response.") from None

    def delete_history(self, report_id: str, user_id: str, user_access_token: str) -> bool:
        response = self._request(
            "DELETE",
            "analysis_reports",
            user_id,
            user_access_token,
            params={"id": f"eq.{report_id}", "select": "id"},
            prefer="return=representation",
        )
        try:
            return bool(response.json())
        except ValueError:
            return False
