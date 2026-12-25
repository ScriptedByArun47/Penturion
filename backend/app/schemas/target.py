from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


TargetType = Literal["domain", "ip", "url"]

AuthorizationStatus = Literal[
    "pending",
    "approved",
    "rejected",
    "revoked",
    "expired",
]


def _validate_auth_headers(
    headers: dict[str, str] | None,
) -> dict[str, str] | None:
    if headers is None:
        return None
    cleaned: dict[str, str] = {}
    for raw_k, raw_v in headers.items():
        k = raw_k.strip()
        v = raw_v.strip()
        if not k or not v:
            continue
        if any(c in k or c in v for c in ("\r", "\n")):
            raise ValueError("Header names and values must not contain newlines")
        cleaned[k] = v
    return cleaned or None


class TargetCreate(BaseModel):
    value: str = Field(min_length=1, max_length=253)
    target_type: TargetType
    notes: str | None = Field(default=None, max_length=5000)
    auth_headers: dict[str, str] | None = None

    @field_validator("auth_headers")
    @classmethod
    def check_auth_headers(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_auth_headers(v)

    @field_validator("value")
    @classmethod
    def validate_value(cls, value: str) -> str:
        value = value.strip()

        if not value:
            raise ValueError("Target value cannot be empty")

        if any(character.isspace() for character in value):
            raise ValueError(
                "Target value must not contain whitespace"
            )

        return value


class TargetUpdate(BaseModel):
    value: str | None = Field(
        default=None,
        min_length=1,
        max_length=253,
    )
    notes: str | None = Field(default=None, max_length=5000)
    auth_headers: dict[str, str] | None = None

    @field_validator("auth_headers")
    @classmethod
    def check_auth_headers(cls, v: dict[str, str] | None) -> dict[str, str] | None:
        return _validate_auth_headers(v)

    @field_validator("value")
    @classmethod
    def validate_value(cls, value: str | None) -> str | None:
        if value is None:
            return None

        value = value.strip()

        if not value:
            raise ValueError("Target value cannot be empty")

        if any(character.isspace() for character in value):
            raise ValueError(
                "Target value must not contain whitespace"
            )

        return value


class TargetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    project_id: str
    value: str
    target_type: str
    authorization_status: AuthorizationStatus
    notes: str | None
    has_auth_headers: bool = False
    created_at: datetime