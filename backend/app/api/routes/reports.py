"""API routes for scan assessment reports."""

import json
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User
from app.reports.pdf_generator import generate_scan_pdf_report
from app.schemas.report import ReportResponse


router = APIRouter(
    prefix="/reports",
    tags=["Reports"],
    dependencies=[Depends(get_current_user)],
)


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "informational": 0,
    }
    for f in findings:
        key = f.severity.lower()
        counts[key] = counts.get(key, 0) + 1
    return counts


@router.get("", response_model=list[ReportResponse])
def list_reports(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List assessment reports generated from the user's scans."""
    rows = db.execute(
        select(Scan, Target, Project)
        .join(Target, Scan.target_id == Target.id)
        .join(Project, Target.project_id == Project.id)
        .where(Scan.requested_by == current_user.id)
        .order_by(Scan.created_at.desc())
    ).all()

    reports: list[ReportResponse] = []
    for scan, target, project in rows:
        findings = list(
            db.scalars(
                select(Finding).where(Finding.scan_id == scan.id)
            ).all()
        )
        reports.append(
            ReportResponse(
                id=scan.id,
                scan_id=scan.id,
                name=f"{project.name} - {target.value}",
                project=project.name,
                target=target.value,
                scan_status=scan.status,
                findings_count=len(findings),
                severity_counts=_severity_counts(findings),
                generated=scan.completed_at or scan.created_at,
            )
        )

    return reports


@router.get("/{scan_id}/download")
def download_report(
    scan_id: str,
    format: Literal["json", "text", "pdf"] = Query(default="json"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Download a structured security assessment report for an owned scan."""
    row = db.execute(
        select(Scan, Target, Project)
        .join(Target, Scan.target_id == Target.id)
        .join(Project, Target.project_id == Project.id)
        .where(
            Scan.id == scan_id,
            Scan.requested_by == current_user.id,
        )
    ).first()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found",
        )

    scan, target, project = row
    findings = list(
        db.scalars(
            select(Finding)
            .where(Finding.scan_id == scan.id)
            .order_by(Finding.created_at.asc())
        ).all()
    )

    if format == "pdf":
        pdf_bytes = generate_scan_pdf_report(
            project_name=project.name,
            target_value=target.value,
            target_type=target.target_type,
            scan_id=scan.id,
            scan_status=scan.status,
            generated_at=scan.completed_at or scan.created_at,
            severity_counts=_severity_counts(findings),
            findings=findings,
        )
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="penturion-report-{scan.id}.pdf"'
            },
        )

    if format == "text":
        lines = [
            "PENTURION Security Assessment Report",
            f"Project: {project.name}",
            f"Target: {target.value} ({target.target_type})",
            f"Scan ID: {scan.id}",
            f"Status: {scan.status}",
            f"Total Findings: {len(findings)}",
            "",
            "Findings:",
        ]
        for idx, f in enumerate(findings, start=1):
            lines.extend(
                [
                    f"{idx}. [{f.severity.upper()}] {f.title} ({f.scanner_name}) CVSS: {f.cvss_score if f.cvss_score is not None else 'N/A'}",
                    f"   Description: {f.description}",
                    f"   Remediation: {f.remediation or 'N/A'}",
                    "",
                ]
            )
        return Response(
            content="\n".join(lines),
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="penturion-report-{scan.id}.txt"'
            },
        )

    payload = {
        "application": "PENTURION",
        "scan_id": scan.id,
        "project": project.name,
        "target": target.value,
        "scan_status": scan.status,
        "severity_counts": _severity_counts(findings),
        "findings": [
            {
                "id": f.id,
                "scanner_name": f.scanner_name,
                "title": f.title,
                "severity": f.severity,
                "description": f.description,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "cvss_score": f.cvss_score,
                "cvss_vector": f.cvss_vector,
                "created_at": f.created_at.isoformat(),
            }
            for f in findings
        ],
    }
    return Response(
        content=json.dumps(payload, indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="penturion-report-{scan.id}.json"'
        },
    )
