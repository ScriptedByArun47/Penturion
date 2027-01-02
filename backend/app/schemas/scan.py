"""Pydantic schemas for scan management."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ScanLoginConfig(BaseModel):
    """Optional form-based login credentials for authenticated scans."""

    login_url: str = Field(min_length=1, max_length=2000)
    username: str = Field(min_length=1, max_length=200)
    password: str = Field(min_length=1, max_length=200)
    username_field: str = Field(default="username", min_length=1, max_length=100)
    password_field: str = Field(default="password", min_length=1, max_length=100)


class ScanCreate(BaseModel):
    """Request to create a scan for an authorized target."""

    target_id: str = Field(min_length=1, max_length=36)
    authorization_request_id: str = Field(min_length=36, max_length=36)
    scan_type: Literal["web", "full"] = "full"
    crawl_depth: int = Field(default=2, ge=1, le=5)
    max_crawl_urls: int = Field(default=100, ge=10, le=500)
    auth_headers: dict[str, str] | None = None
    secondary_auth_headers: dict[str, str] | None = None
    login_config: ScanLoginConfig | None = None


class ScanResponse(BaseModel):
    """Public scan details returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    target_id: str
    requested_by: str
    status: str
    scan_type: str
    error_message: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    cancel_requested_at: datetime | None = None


class AgentExecutionResponse(BaseModel):
    """Per-agent execution telemetry for a scan."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    agent_id: str
    agent_name: str
    attempt_number: int
    status: str
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_ms: int | None = None
    findings_count: int
    assets_discovered: int
    error_message: str | None = None


class ScanCompareFindingItem(BaseModel):
    change: Literal["new", "fixed", "still_open"]
    title: str
    severity: str
    scanner_name: str
    in_baseline: bool
    in_current: bool


class ScanCompareResponse(BaseModel):
    baseline_scan_id: str
    current_scan_id: str
    new_count: int
    fixed_count: int
    still_open_count: int
    severity_before: dict[str, int]
    severity_now: dict[str, int]
    items: list[ScanCompareFindingItem]


class CoverageHostCell(BaseModel):
    agent_id: str
    agent_name: str
    host: str
    status: Literal["tested", "findings", "failed", "skipped"]
    findings_count: int = 0
    error_message: str | None = None


class ScanCoverageResponse(BaseModel):
    scan_id: str
    target: str
    hosts: list[str]
    agents: list[str]
    completed_pct: int
    failed_count: int
    skipped_count: int
    cells: list[CoverageHostCell]
    not_covered: list[str]