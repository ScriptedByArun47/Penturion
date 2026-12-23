"""API routes for vulnerability findings."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.evidence.store import load_finding_evidence
from app.findings.analyzer import analyze_finding
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.schemas.finding import (
    FindingAnalysisResponse,
    FindingResponse,
    FindingUpdate,
)


router = APIRouter(
    prefix="/findings",
    tags=["Findings"],
    dependencies=[Depends(get_current_user)],
)


@router.get("", response_model=list[FindingResponse])
def list_findings(
    scan_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    triage_status: str | None = Query(default=None, alias="status"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List vulnerability findings belonging to the authenticated user's scans."""
    statement = (
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Scan.requested_by == current_user.id)
    )

    if scan_id is not None:
        statement = statement.where(Finding.scan_id == scan_id)

    if severity is not None:
        statement = statement.where(Finding.severity == severity.lower())

    if triage_status is not None:
        statement = statement.where(Finding.status == triage_status.lower())

    statement = statement.order_by(Finding.created_at.desc())
    return list(db.scalars(statement).all())


@router.get("/{finding_id}", response_model=FindingResponse)
def get_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve a single finding owned by the authenticated user."""
    statement = (
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(
            Finding.id == finding_id,
            Scan.requested_by == current_user.id,
        )
    )

    finding = db.scalars(statement).first()
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    return finding


@router.get("/{finding_id}/evidence")
def get_finding_evidence(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve stored evidence artifact for an owned finding."""
    statement = (
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(
            Finding.id == finding_id,
            Scan.requested_by == current_user.id,
        )
    )

    finding = db.scalars(statement).first()
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    stored = load_finding_evidence(
        scan_id=finding.scan_id,
        finding_id=finding.id,
    )
    if stored is not None:
        return stored

    return {
        "finding_id": finding.id,
        "scan_id": finding.scan_id,
        "scanner_name": finding.scanner_name,
        "title": finding.title,
        "severity": finding.severity,
        "evidence": finding.evidence,
    }


@router.post("/{finding_id}/analyze", response_model=FindingAnalysisResponse)
def analyze_finding_endpoint(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Return structured defensive risk analysis and remediation steps for a finding."""
    statement = (
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(
            Finding.id == finding_id,
            Scan.requested_by == current_user.id,
        )
    )

    finding = db.scalars(statement).first()
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    return analyze_finding(finding)


@router.patch("/{finding_id}", response_model=FindingResponse)
def update_finding_triage(
    finding_id: str,
    payload: FindingUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update triage status or report inclusion for an owned finding."""
    statement = (
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(
            Finding.id == finding_id,
            Scan.requested_by == current_user.id,
        )
    )

    finding = db.scalars(statement).first()
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    if payload.status is not None:
        finding.status = payload.status
    if payload.in_report is not None:
        finding.in_report = payload.in_report

    db.commit()
    db.refresh(finding)
    return finding
