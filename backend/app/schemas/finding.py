"""Pydantic schemas for vulnerability findings."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict


FindingTriageStatus = Literal[
    "new",
    "triaged",
    "retest",
    "accepted",
    "false_positive",
]


class FindingResponse(BaseModel):
    """Public finding details returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    scan_id: str
    scanner_name: str
    title: str
    severity: str
    status: str = "new"
    in_report: bool = False
    description: str
    evidence: dict[str, Any]
    remediation: str
    cvss_score: float | None = None
    cvss_vector: str | None = None
    created_at: datetime


class FindingUpdate(BaseModel):
    """Partial update for finding triage status and report inclusion."""

    status: FindingTriageStatus | None = None
    in_report: bool | None = None


class FindingAnalysisResponse(BaseModel):
    """Structured defensive analysis for a vulnerability finding."""

    finding_id: str
    title: str
    severity: str
    cvss_score: float | None = None
    priority: str
    risk_summary: str
    remediation_steps: list[str]
    verification_guidance: str


class FindingRetestResponse(BaseModel):
    """Response returned when scheduling a verification retest for a finding."""

    finding: FindingResponse
    retest_scan_id: str | None = None
    message: str
