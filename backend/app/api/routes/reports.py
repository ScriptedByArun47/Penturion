"""API routes for scan assessment reports."""

import json
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.agent_execution import AgentExecution
from app.models.authorization import AuthorizationRequest
from app.models.finding import Finding
from app.models.project import Project
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User
from app.reports.pdf_generator import generate_scan_pdf_report
from app.reports.reproduction import build_reproduction_and_poc
from app.schemas.report import ReportResponse


router = APIRouter(
    prefix="/reports",
    tags=["Reports"],
    dependencies=[Depends(get_current_user)],
)


REPORT_SEVERITIES = ("critical", "high", "medium", "low")


def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {sev: 0 for sev in REPORT_SEVERITIES}
    for f in findings:
        key = f.severity.lower()
        if key in counts:
            counts[key] += 1
    return counts


def _filter_report_findings(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.severity.lower() in REPORT_SEVERITIES]


@router.get("", response_model=list[ReportResponse])
def list_reports(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List assessment reports generated from scans."""
    statement = (
        select(Scan, Target, Project)
        .join(Target, Scan.target_id == Target.id)
        .join(Project, Target.project_id == Project.id)
    )
    if current_user.role not in {"reviewer", "admin"}:
        statement = statement.where(Scan.requested_by == current_user.id)
    rows = db.execute(statement.order_by(Scan.created_at.desc())).all()

    reports: list[ReportResponse] = []
    for scan, target, project in rows:
        findings = _filter_report_findings(
            list(
                db.scalars(
                    select(Finding).where(Finding.scan_id == scan.id)
                ).all()
            )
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
    audience: str = Query(default="technical"),
    include_summary: bool = Query(default=True),
    include_scope: bool = Query(default=True),
    include_evidence: bool = Query(default=True),
    only_in_report: bool = Query(default=False),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Download a structured security assessment report for an authorized scan."""
    statement = (
        select(Scan, Target, Project)
        .join(Target, Scan.target_id == Target.id)
        .join(Project, Target.project_id == Project.id)
        .where(Scan.id == scan_id)
    )
    if current_user.role not in {"reviewer", "admin"}:
        statement = statement.where(Scan.requested_by == current_user.id)
    row = db.execute(statement).first()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found",
        )

    scan, target, project = row
    statement = (
        select(Finding)
        .where(Finding.scan_id == scan.id)
        .order_by(Finding.created_at.asc())
    )
    if only_in_report:
        statement = statement.where(Finding.in_report.is_(True))
    findings = _filter_report_findings(list(db.scalars(statement).all()))

    if format == "pdf":
        auth_req = db.scalars(
            select(AuthorizationRequest)
            .where(
                AuthorizationRequest.target_id == target.id,
                AuthorizationRequest.status == "approved",
            )
            .order_by(AuthorizationRequest.reviewed_at.desc())
        ).first()
        executions = list(
            db.scalars(
                select(AgentExecution)
                .where(AgentExecution.scan_id == scan.id)
                .order_by(AgentExecution.agent_id.asc())
            ).all()
        )
        pdf_bytes = generate_scan_pdf_report(
            project_name=project.name,
            target_value=target.value,
            target_type=target.target_type,
            scan_id=scan.id,
            scan_status=scan.status,
            generated_at=scan.completed_at or scan.created_at,
            severity_counts=_severity_counts(findings),
            findings=findings,
            scan_type=scan.scan_type,
            audience=audience,
            include_summary=include_summary,
            include_scope=include_scope,
            include_evidence=include_evidence,
            authorization_scope=auth_req.requested_scope if auth_req else None,
            authorization_expires_at=auth_req.expires_at if auth_req else None,
            executions=executions,
            started_at=scan.started_at,
            completed_at=scan.completed_at,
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
            f"Audience: {audience.title()}",
            f"Project: {project.name}",
        ]
        if include_scope:
            lines.append(f"Target: {target.value} ({target.target_type})")
        lines.extend([f"Scan ID: {scan.id}", f"Status: {scan.status}"])
        if include_summary:
            lines.append(f"Total Findings: {len(findings)}")
        lines.extend(["", "Findings:"])
        for idx, f in enumerate(findings, start=1):
            lines.append(
                f"{idx}. [{f.severity.upper()}] {f.title} ({f.scanner_name}) CVSS: {f.cvss_score if f.cvss_score is not None else 'N/A'}"
            )
            if include_evidence:
                repro = build_reproduction_and_poc(f)
                lines.extend(
                    [
                        f"   Description: {f.description}",
                        "   Steps to Reproduce:",
                        *[f"     {s_i}. {st}" for s_i, st in enumerate(repro["steps_to_reproduce"], start=1)],
                        f"   Proof of Concept: {repro['poc_curl']}",
                        f"   Remediation: {f.remediation or 'N/A'}",
                    ]
                )
            lines.append("")
        return Response(
            content="\n".join(lines),
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="penturion-report-{scan.id}.txt"'
            },
        )

    payload = {
        "application": "PENTURION",
        "audience": audience,
        "scan_id": scan.id,
        "project": project.name,
        "target": target.value if include_scope else None,
        "scan_status": scan.status,
        "severity_counts": _severity_counts(findings) if include_summary else None,
        "findings": [
            {
                "id": f.id,
                "scanner_name": f.scanner_name,
                "title": f.title,
                "severity": f.severity,
                "status": f.status,
                "description": f.description,
                "evidence": f.evidence if include_evidence else {},
                **(
                    build_reproduction_and_poc(f)
                    if include_evidence
                    else {}
                ),
                "remediation": f.remediation if include_evidence else "",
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
