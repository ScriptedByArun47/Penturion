"""Pydantic schemas for scan reports."""

from datetime import datetime

from pydantic import BaseModel


class ReportResponse(BaseModel):
    """Summary of an available scan assessment report."""

    id: str
    scan_id: str
    name: str
    project: str
    target: str
    scan_status: str
    findings_count: int
    severity_counts: dict[str, int]
    generated: datetime
