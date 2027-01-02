"""Pydantic schemas for Admin API endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class AdminScanSummary(BaseModel):
    id: str
    target_id: str
    target_value: str
    requested_by: str
    requested_by_email: str
    status: str
    scan_type: str
    agents_completed: int
    agents_total: int
    issues_count: int
    error_message: str | None = None
    created_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None


class AdminAgentIssueItem(BaseModel):
    scan_id: str
    target_value: str
    agent_id: str
    agent_name: str
    severity_label: str  # Error | Warning | Retried | Failed
    message: str
    created_at: datetime


class AdminDashboardResponse(BaseModel):
    scans_running: int
    scans_completed: int
    scans_failed: int
    agent_issues: int
    active_users: int
    recent_scans: list[AdminScanSummary]
    issues: list[AdminAgentIssueItem]


class PaginatedScansResponse(BaseModel):
    items: list[AdminScanSummary]
    total: int
    page: int
    page_size: int


class AdminAgentRunSummary(BaseModel):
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
    exchanges_count: int
    error_message: str | None = None


class PaginatedAgentRunsResponse(BaseModel):
    items: list[AdminAgentRunSummary]
    total: int
    page: int
    page_size: int


class AdminHttpExchangeDetail(BaseModel):
    id: str
    method: str
    url: str
    request_headers: dict[str, Any]
    request_body: str
    request_truncated: bool
    response_status: int | None = None
    response_headers: dict[str, Any]
    response_body: str
    response_truncated: bool
    duration_ms: int | None = None
    created_at: datetime


class AdminAgentRunDetailResponse(BaseModel):
    scan_id: str
    target_value: str
    agent_id: str
    agent_name: str
    attempt_number: int
    status: str
    started_at: datetime | None = None
    completed_at: datetime | None = None
    duration_ms: int | None = None
    error_message: str | None = None
    received_from: list[str]
    sent_to: list[str]
    exchanges: list[AdminHttpExchangeDetail]
    raw_tool_output: str
    raw_output_truncated: bool
    parsed_findings: list[dict[str, Any]]
    error_detail: str | None = None


class AdminHandoffItem(BaseModel):
    id: str
    scan_id: str
    source_agent: str
    source_agent_name: str
    target_agent: str
    target_agent_name: str
    data_type: str
    item_count: int
    payload: str
    payload_truncated: bool
    created_at: datetime


class PaginatedHandoffsResponse(BaseModel):
    items: list[AdminHandoffItem]
    total: int
    page: int
    page_size: int


class AdminUserItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    email: str
    role: str
    is_active: bool
    created_at: datetime
    updated_at: datetime
    last_active_at: datetime | None = None


class PaginatedUsersResponse(BaseModel):
    items: list[AdminUserItem]
    total: int
    page: int
    page_size: int


class AdminUserInviteRequest(BaseModel):
    email: EmailStr
    role: Literal["tester", "user", "reviewer", "admin"] = "tester"
    password: str = Field(min_length=8, max_length=128)


class AdminUserRoleUpdate(BaseModel):
    role: Literal["tester", "user", "reviewer", "admin"]


class AdminUserStatusUpdate(BaseModel):
    is_active: bool


class AdminAuditLogItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    user_id: str | None = None
    user_email: str
    action: str
    target_item: str
    ip_address: str | None = None
    metadata_json: dict[str, Any]
    created_at: datetime


class PaginatedAuditLogsResponse(BaseModel):
    items: list[AdminAuditLogItem]
    total: int
    page: int
    page_size: int


class AdminRetentionCleanupResponse(BaseModel):
    retention_days: int
    exchanges_deleted: int
    outputs_deleted: int
    handoffs_deleted: int
