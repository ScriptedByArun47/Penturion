"""API routes for vulnerability findings."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.evidence.store import load_finding_evidence
from app.findings.analyzer import analyze_finding
from app.models.authorization import AuthorizationRequest
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.schemas.finding import (
    FindingAnalysisResponse,
    FindingResponse,
    FindingRetestResponse,
    FindingUpdate,
)
from app.services.scan_service import ScanAuthorizationError, create_scan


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
    )
    if current_user.role not in {"reviewer", "admin"}:
        statement = statement.where(Scan.requested_by == current_user.id)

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


@router.post("/{finding_id}/retest", response_model=FindingRetestResponse)
def retest_finding_endpoint(
    finding_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Mark a finding for retest and queue a verification scan if authorized."""
    row = db.execute(
        select(Finding, Scan)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(
            Finding.id == finding_id,
            Scan.requested_by == current_user.id,
        )
    ).first()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found",
        )

    finding, orig_scan = row
    finding.status = "retest"
    db.commit()
    db.refresh(finding)

    auth_req = db.scalars(
        select(AuthorizationRequest)
        .where(
            AuthorizationRequest.target_id == orig_scan.target_id,
            AuthorizationRequest.status == "approved",
        )
        .order_by(AuthorizationRequest.reviewed_at.desc())
    ).first()

    if auth_req is None:
        return FindingRetestResponse(
            finding=finding,
            retest_scan_id=None,
            message="Finding marked for retest. No active approved authorization found to queue a scan.",
        )

    try:
        retest_scan = create_scan(
            db=db,
            target_id=orig_scan.target_id,
            owner_id=current_user.id,
            authorization_request_id=auth_req.id,
            scan_type=orig_scan.scan_type if orig_scan.scan_type in ("web", "full") else "full",
        )
    except ScanAuthorizationError as exc:
        return FindingRetestResponse(
            finding=finding,
            retest_scan_id=None,
            message=f"Finding marked for retest, but scan could not be queued: {exc}",
        )

    return FindingRetestResponse(
        finding=finding,
        retest_scan_id=retest_scan.id,
        message=f"Verification scan {retest_scan.id[:8]} queued for retest.",
    )
