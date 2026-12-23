"""Pydantic schemas for user settings."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class UserSettingsResponse(BaseModel):
    """User preferences returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    appearance: Literal["dark", "light"] = "dark"
    requests_per_second: int = 10
    http_timeout_seconds: int = 30
    retries: int = 2


class UserSettingsUpdate(BaseModel):
    """Update payload for user preferences."""

    appearance: Literal["dark", "light"] | None = None
    requests_per_second: int | None = Field(default=None, ge=1, le=500)
    http_timeout_seconds: int | None = Field(default=None, ge=1, le=300)
    retries: int | None = Field(default=None, ge=0, le=10)
