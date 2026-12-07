"""Standard API error envelope."""

from pydantic import BaseModel, ConfigDict, Field


class ErrorEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    detail: str = Field(min_length=1, max_length=300)
    code: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")
    request_id: str = Field(min_length=1, max_length=64)
    retryable: bool
