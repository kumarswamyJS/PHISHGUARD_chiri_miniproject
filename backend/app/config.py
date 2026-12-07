"""Environment-backed application settings."""

from functools import lru_cache
import re
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_env: Literal["development", "test", "staging", "production"] = "development"
    app_name: str = "PHISHGUARD API"
    api_prefix: str = "/api/v1"
    app_origins: str = ""
    trusted_hosts: str = ""
    log_level: str = "INFO"
    log_format: Literal["json", "text"] = "json"
    request_timeout_seconds: float = Field(default=30, gt=0, le=300)

    supabase_url: str = ""
    supabase_publishable_key: str = ""
    supabase_secret_key: SecretStr = SecretStr("")
    supabase_connect_timeout_seconds: float = Field(default=5, gt=0, le=60)
    supabase_read_timeout_seconds: float = Field(default=15, gt=0, le=120)
    session_cookie_name: str = "phishguard_session"
    session_refresh_cookie_name: str = "phishguard_refresh"
    session_cookie_secure: bool = False
    session_cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    session_cookie_domain: str = ""
    csrf_cookie_name: str = "phishguard_csrf"
    csrf_header_name: str = "X-CSRF-Token"
    session_refresh_max_age_seconds: int = Field(default=2_592_000, ge=60, le=31_536_000)
    auth_redirect_url: str = ""
    report_retention_days: int = Field(default=90, ge=1, le=3650)

    risk_ruleset_version: str = Field(default="evidence-points-v1", min_length=1, max_length=64)
    risk_band_guarded_min: int = Field(default=20, ge=1, le=100)
    risk_band_medium_min: int = Field(default=40, ge=2, le=100)
    risk_band_high_min: int = Field(default=60, ge=3, le=100)
    risk_band_critical_min: int = Field(default=80, ge=4, le=100)

    groq_api_key: SecretStr = SecretStr("")
    groq_model_text: str = ""
    groq_model_text_fallback: str = ""
    gemini_api_key: SecretStr = SecretStr("")
    gemini_model_vision: str = ""
    gemini_model_vision_fallback: str = ""
    ai_connect_timeout_seconds: float = Field(default=5, gt=0, le=60)
    ai_read_timeout_seconds: float = Field(default=45, gt=0, le=300)
    ai_max_retries: int = Field(default=1, ge=0, le=5)
    ai_max_output_tokens: int = Field(default=1024, ge=1, le=32768)

    max_upload_bytes: int = Field(default=8_388_608, ge=1, le=52_428_800)
    max_text_chars: int = Field(default=20_000, ge=1, le=1_000_000)
    rate_limit_requests: int = Field(default=60, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    rate_limit_analysis_requests: int = Field(default=10, ge=1)
    rate_limit_analysis_window_seconds: int = Field(default=3600, ge=1)

    @field_validator("api_prefix")
    @classmethod
    def validate_api_prefix(cls, value: str) -> str:
        value = value.strip()
        if not value.startswith("/") or value == "/" or value.endswith("/"):
            raise ValueError("API_PREFIX must start with '/' and must not end with '/'")
        return value

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        normalized = value.upper()
        if normalized not in {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}:
            raise ValueError("LOG_LEVEL must be a standard Python logging level")
        return normalized

    @field_validator("session_cookie_name", "csrf_cookie_name", "csrf_header_name")
    @classmethod
    def validate_header_tokens(cls, value: str) -> str:
        if not value.strip() or any(char in value for char in "\r\n;= "):
            raise ValueError("Cookie/header names must be nonempty tokens")
        return value

    @field_validator("risk_ruleset_version")
    @classmethod
    def validate_risk_ruleset_version(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
            raise ValueError("RISK_RULESET_VERSION must be a short identifier")
        return value

    @field_validator("session_cookie_samesite")
    @classmethod
    def validate_secure_none(cls, value: str, info):
        if value == "none" and not info.data.get("session_cookie_secure", False):
            raise ValueError("SameSite=None requires SESSION_COOKIE_SECURE=true")
        return value

    @model_validator(mode="after")
    def validate_risk_bands(self):
        thresholds = (
            self.risk_band_guarded_min,
            self.risk_band_medium_min,
            self.risk_band_high_min,
            self.risk_band_critical_min,
        )
        if tuple(sorted(set(thresholds))) != thresholds:
            raise ValueError("Risk band thresholds must be strictly increasing")
        return self

    @property
    def app_origin_list(self) -> list[str]:
        return [item.strip() for item in self.app_origins.split(",") if item.strip()]

    @property
    def trusted_host_list(self) -> list[str]:
        return [item.strip() for item in self.trusted_hosts.split(",") if item.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
