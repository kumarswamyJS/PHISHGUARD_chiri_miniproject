"""History and structured report persistence schemas."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class HistorySummary(BaseModel):
    model_config = ConfigDict(extra="forbid")
    top_features: list[str] | None = None
    tactics_detected: list[str] | None = None


class HistoryItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    analysis_type: Literal["url", "message", "screenshot"]
    classification: str
    risk_level: str
    model_version: str = ""
    summary: HistorySummary = Field(default_factory=HistorySummary)
    created_at: int


class ReportRecord(BaseModel):
    """Persistable report projection; raw submitted content is intentionally absent."""

    model_config = ConfigDict(extra="forbid")
    id: str | None = None
    analysis_type: Literal["url", "message", "screenshot"]
    classification: str
    risk_level: str
    risk_score: int | None = Field(default=None, ge=0, le=100)
    model_version: str = ""
    summary: HistorySummary = Field(default_factory=HistorySummary)
    report_data: dict[str, Any] = Field(default_factory=dict)
    report_schema_version: int = 1
    created_at: int | None = None

    @field_validator("report_data")
    @classmethod
    def disallow_raw_input_fields(cls, value: dict[str, Any]) -> dict[str, Any]:
        forbidden = {
            "url", "text", "email", "email_body", "raw_input", "screenshot", "image_bytes",
            "extracted_text", "ocr_text", "decoded_qr_contents",
        }

        def inspect(item: Any) -> None:
            if isinstance(item, dict):
                for key, child in item.items():
                    if str(key).casefold() in forbidden:
                        raise ValueError("Raw submitted content cannot be persisted in report_data")
                    inspect(child)
            elif isinstance(item, list):
                for child in item:
                    inspect(child)

        inspect(value)
        return value
