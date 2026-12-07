"""Authentication API request and response schemas."""

import re
from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, field_validator


def normalize_email(value: str) -> str:
    email = value.strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise ValueError("A valid email address is required")
    return email


class AuthRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)

    @field_validator("email")
    @classmethod
    def valid_email(cls, value: str) -> str:
        return normalize_email(value)


class LoginRequest(AuthRequest):
    password: str = Field(min_length=1, max_length=128)


class RegisterRequest(AuthRequest):
    password: str = Field(min_length=12, max_length=128)


class ForgotPasswordRequest(AuthRequest):
    pass


class ResetPasswordRequest(AuthRequest):
    token: str = Field(min_length=32, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class User(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str
    email: str
    created_at: int

    @classmethod
    def from_supabase(cls, user: dict) -> "User":
        created = user.get("created_at") or user.get("createdAt")
        if isinstance(created, str):
            created = datetime.fromisoformat(created.replace("Z", "+00:00"))
        if isinstance(created, datetime):
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            created = int(created.timestamp())
        if created is None:
            raise ValueError("Supabase user response did not include created_at")
        return cls(id=str(user["id"]), email=normalize_email(user["email"]), created_at=int(created))


class MessageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")
    message: str
