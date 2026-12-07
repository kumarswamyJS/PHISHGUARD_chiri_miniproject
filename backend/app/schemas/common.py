"""Common operational schemas."""

from pydantic import BaseModel, ConfigDict


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str


class ReadinessResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str
    checks: dict[str, str]


class ApiStatusResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    service: str
    api_version: str
    status: str
