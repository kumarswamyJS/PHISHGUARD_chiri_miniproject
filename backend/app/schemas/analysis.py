"""Analysis request, evidence, and backwards-compatible response schemas."""

import re
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class URLAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=1, max_length=4096)

    @field_validator("url")
    @classmethod
    def valid_url_structure(cls, value: str) -> str:
        value = value.strip()
        if not value or any(char.isspace() or ord(char) < 32 for char in value):
            raise ValueError("Provide a valid URL")
        try:
            parsed = urlsplit(value)
            _ = parsed.port  # Validate malformed/non-numeric ports.
        except ValueError:
            raise ValueError("Provide a valid URL") from None
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("URL must include an http or https scheme and a hostname")
        return value


class MessageAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=20000)

    @field_validator("text")
    @classmethod
    def nonempty_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Message text cannot be empty")
        return value


class ScreenshotTextRequest(BaseModel):
    """Reviewed text submitted from the screenshot review step."""

    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=20_000)

    @field_validator("text")
    @classmethod
    def nonempty_reviewed_text(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Reviewed text cannot be empty")
        return value


class EvidenceFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=300)
    severity: Literal["info", "low", "medium", "high", "critical"]
    source: Literal[
        "url_scanner", "message_scanner", "embedded_url_scanner", "groq_interpretation",
        "gemini_interpretation", "screenshot_ocr_scanner", "screenshot_qr_scanner",
    ]
    observed_value: str | None = Field(default=None, max_length=100)
    provenance: Literal["deterministic_scanner", "ai_candidate"] = "deterministic_scanner"
    verification_status: Literal["observed", "unverified", "not_available", "conflicting"] = "observed"
    points: int = Field(default=0, ge=0, le=100)

    @model_validator(mode="before")
    @classmethod
    def infer_provenance(cls, value):
        if isinstance(value, dict) and "provenance" not in value:
            if value.get("source") in {"groq_interpretation", "gemini_interpretation"}:
                value = {**value, "provenance": "ai_candidate"}
        return value

    @model_validator(mode="after")
    def validate_provenance_source(self):
        is_candidate_source = self.source in {"groq_interpretation", "gemini_interpretation"}
        if is_candidate_source != (self.provenance == "ai_candidate"):
            raise ValueError("Finding provenance must match its source")
        return self


class ModelFindings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    label: str
    notice: str
    summary: str
    evidence: list[str] = Field(default_factory=list)
    recommended_action: str


class Confidence(BaseModel):
    model_config = ConfigDict(extra="forbid")
    level: Literal["low", "moderate", "high"]
    rationale: str
    notes: list[str] = Field(default_factory=list)


class ScoringMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ruleset_version: str
    scorer_version: str
    method: str
    calibration_status: Literal["uncalibrated_heuristic"] = "uncalibrated_heuristic"
    score_cap: int = Field(default=100, ge=1, le=100)
    band_thresholds: dict[str, int]
    scored_categories: list[str] = Field(default_factory=list)
    excluded_finding_count: int = Field(default=0, ge=0)
    duplicate_category_count: int = Field(default=0, ge=0)
    conflicting_categories: list[str] = Field(default_factory=list)
    inconclusive_reason: str | None = None


class Analysis(BaseModel):
    """Maintains current UI fields and adds structured, cautious report data."""

    model_config = ConfigDict(extra="forbid")
    analysis_id: str
    type: Literal["url", "message", "screenshot"]
    classification: str
    risk_level: Literal["low", "guarded", "medium", "high", "critical", "inconclusive", "needs_review"]
    model_version: str = "deterministic-v1"
    model_id: str | None = None
    model_revision: str | None = None
    model_findings: ModelFindings
    suspicious_link_strings: list[str] = Field(default_factory=list)
    extracted_text: str | None = None
    decoded_qr_contents: list[str] | None = None
    notice: str | None = None
    created_at: int
    schema_version: int = 1
    risk_score: int | None = Field(default=None, ge=0, le=100)
    threats_found: list[str] = Field(default_factory=list)
    red_flags: list[str] = Field(default_factory=list)
    evidence: list[EvidenceFinding] = Field(default_factory=list)
    confidence: Confidence
    scoring_metadata: ScoringMetadata | None = None
    limitations: list[str] = Field(default_factory=list)
    scanner_metadata: dict[str, Any] = Field(default_factory=dict)
