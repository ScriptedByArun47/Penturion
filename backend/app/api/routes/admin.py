"""Admin-only API routes for agent telemetry, handoffs, user/role management, audit log, and SSE."""

from __future__ import annotations

import asyncio
import json
from typing import AsyncGenerator

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import require_admin
from app.config import settings
from app.core.database import get_db
from app.core.redaction import decompress_text, redact_headers, redact_json, redact_text, redact_url
from app.core.security import hash_password
from app.models.admin_telemetry import (
    AgentHandoff,
    AgentHttpExchange,
    AgentOutput,
    AuditLog,
)
from app.models.agent_execution import AgentExecution
from app.models.scan import Scan
from app.models.target import Target
from app.models.user import User
from app.scanners.registry import AGENT_REGISTRY, get_enabled_agents
from app.schemas.admin import (
    AdminAgentIssueItem,
    AdminAgentRunDetailResponse,
    AdminAgentRunSummary,
    AdminAuditLogItem,
    AdminDashboardResponse,
    AdminHandoffItem,
    AdminHttpExchangeDetail,
    AdminRetentionCleanupResponse,
    AdminScanSummary,
    AdminUserInviteRequest,
    AdminUserItem,
    AdminUserRoleUpdate,
    AdminUserStatusUpdate,
    PaginatedAgentRunsResponse,
    PaginatedAuditLogsResponse,
    PaginatedHandoffsResponse,
    PaginatedScansResponse,
    PaginatedUsersResponse,
)
from app.services.telemetry_service import purge_expired_raw_data, record_audit_log

router = APIRouter(
    prefix="/admin",
    tags=["Admin"],
    dependencies=[Depends(require_admin)],
)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _build_scan_summary(db: Session, scan: Scan) -> AdminScanSummary:
    target = db.get(Target, scan.target_id)
    requester = db.get(User, scan.requested_by)
    execs = list(db.scalars(select(AgentExecution).where(AgentExecution.scan_id == scan.id)).all())
    completed_agents = {e.agent_id for e in execs if e.status == "completed"}
    issues_count = sum(1 for e in execs if e.status == "failed" or e.attempt_number > 1 or e.error_message)
    total_agents = len(get_enabled_agents()) if scan.scan_type == "full" else 1
    return AdminScanSummary(
        id=scan.id,
        target_id=scan.target_id,
        target_value=target.value if target else scan.target_id,
        requested_by=scan.requested_by,
        requested_by_email=requester.email if requester else scan.requested_by,
        status=scan.status,
        scan_type=scan.scan_type,
        agents_completed=len(completed_agents),
        agents_total=total_agents,
        issues_count=issues_count,
        error_message=redact_text(scan.error_message) if scan.error_message else None,
        created_at=scan.created_at,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
    )


@router.get("/dashboard", response_model=AdminDashboardResponse)
def get_admin_dashboard(db: Session = Depends(get_db)):
    """Aggregate KPI counts, recent scans, and agent issues for the Admin dashboard."""
    scans_running = db.scalar(select(func.count(Scan.id)).where(Scan.status.in_(["running", "queued"]))) or 0
    scans_completed = db.scalar(select(func.count(Scan.id)).where(Scan.status == "completed")) or 0
    scans_failed = db.scalar(select(func.count(Scan.id)).where(Scan.status == "failed")) or 0
    active_users = db.scalar(select(func.count(User.id)).where(User.is_active.is_(True))) or 0

    issue_execs = list(
        db.scalars(
            select(AgentExecution)
            .where(
                or_(
                    AgentExecution.status == "failed",
                    AgentExecution.attempt_number > 1,
                    AgentExecution.error_message.is_not(None),
                )
            )
            .order_by(AgentExecution.created_at.desc())
            .limit(20)
        ).all()
    )
    agent_issues = (
        db.scalar(
            select(func.count(AgentExecution.id)).where(
                or_(
                    AgentExecution.status == "failed",
                    AgentExecution.attempt_number > 1,
                    AgentExecution.error_message.is_not(None),
                )
            )
        )
        or 0
    )

    recent_scan_rows = list(db.scalars(select(Scan).order_by(Scan.created_at.desc()).limit(10)).all())
    recent_scans = [_build_scan_summary(db, s) for s in recent_scan_rows]

    issues: list[AdminAgentIssueItem] = []
    for ex in issue_execs:
        scan = db.get(Scan, ex.scan_id)
        target = db.get(Target, scan.target_id) if scan else None
        if ex.status == "failed":
            sev = "Failed"
        elif ex.attempt_number > 1:
            sev = "Retried"
        elif ex.error_message and "timeout" in ex.error_message.lower():
            sev = "Warning"
        else:
            sev = "Error"
        issues.append(
            AdminAgentIssueItem(
                scan_id=ex.scan_id,
                target_value=target.value if target else ex.scan_id,
                agent_id=ex.agent_id,
                agent_name=ex.agent_name,
                severity_label=sev,
                message=redact_text(ex.error_message or f"Agent {ex.agent_id} ended with status {ex.status}"),
                created_at=ex.completed_at or ex.started_at or ex.created_at,
            )
        )

    return AdminDashboardResponse(
        scans_running=scans_running,
        scans_completed=scans_completed,
        scans_failed=scans_failed,
        agent_issues=agent_issues,
        active_users=active_users,
        recent_scans=recent_scans,
        issues=issues,
    )


@router.get("/scans", response_model=PaginatedScansResponse)
def list_admin_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Paginated list of all scans across all users."""
    total = db.scalar(select(func.count(Scan.id))) or 0
    rows = list(
        db.scalars(
            select(Scan)
            .order_by(Scan.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return PaginatedScansResponse(
        items=[_build_scan_summary(db, s) for s in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.get("/scans/{scan_id}/runs", response_model=PaginatedAgentRunsResponse)
def list_scan_agent_runs(
    scan_id: str,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Paginated list of agent execution runs for a scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    total = db.scalar(select(func.count(AgentExecution.id)).where(AgentExecution.scan_id == scan_id)) or 0
    rows = list(
        db.scalars(
            select(AgentExecution)
            .where(AgentExecution.scan_id == scan_id)
            .order_by(AgentExecution.agent_id.asc(), AgentExecution.attempt_number.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    items: list[AdminAgentRunSummary] = []
    for row in rows:
        ex_count = (
            db.scalar(
                select(func.count(AgentHttpExchange.id)).where(
                    AgentHttpExchange.scan_id == scan_id,
                    AgentHttpExchange.agent_id == row.agent_id,
                )
            )
            or 0
        )
        items.append(
            AdminAgentRunSummary(
                id=row.id,
                scan_id=row.scan_id,
                agent_id=row.agent_id,
                agent_name=row.agent_name,
                attempt_number=row.attempt_number,
                status=row.status,
                started_at=row.started_at,
                completed_at=row.completed_at,
                duration_ms=row.duration_ms,
                findings_count=row.findings_count,
                assets_discovered=row.assets_discovered,
                exchanges_count=ex_count,
                error_message=redact_text(row.error_message) if row.error_message else None,
            )
        )
    return PaginatedAgentRunsResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/scans/{scan_id}/runs/{agent_id}", response_model=AdminAgentRunDetailResponse)
def get_scan_agent_run_detail(
    scan_id: str,
    agent_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Return one agent run with redacted HTTP exchanges, output, parsed findings, and handoff links."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    target = db.get(Target, scan.target_id)
    exec_row = db.scalar(
        select(AgentExecution)
        .where(AgentExecution.scan_id == scan_id, AgentExecution.agent_id == agent_id)
        .order_by(AgentExecution.attempt_number.desc())
    )
    if exec_row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Agent run not found")

    exchanges_rows = list(
        db.scalars(
            select(AgentHttpExchange)
            .where(AgentHttpExchange.scan_id == scan_id, AgentHttpExchange.agent_id == agent_id)
            .order_by(AgentHttpExchange.created_at.asc())
        ).all()
    )
    output_row = db.scalar(
        select(AgentOutput)
        .where(AgentOutput.scan_id == scan_id, AgentOutput.agent_id == agent_id)
        .order_by(AgentOutput.attempt_number.desc())
    )

    received_from = list(
        dict.fromkeys(
            db.scalars(
                select(AgentHandoff.source_agent).where(
                    AgentHandoff.scan_id == scan_id,
                    AgentHandoff.target_agent == agent_id,
                )
            ).all()
        )
    )
    sent_to = list(
        dict.fromkeys(
            db.scalars(
                select(AgentHandoff.target_agent).where(
                    AgentHandoff.scan_id == scan_id,
                    AgentHandoff.source_agent == agent_id,
                )
            ).all()
        )
    )

    record_audit_log(
        db,
        user_id=current_user.id,
        user_email=current_user.email,
        action="raw_view",
        target_item=f"{agent_id} request and response, scan {scan_id[:8]}",
        ip_address=_client_ip(request),
        metadata={"scan_id": scan_id, "agent_id": agent_id},
    )
    db.commit()

    return AdminAgentRunDetailResponse(
        scan_id=scan_id,
        target_value=target.value if target else scan.target_id,
        agent_id=agent_id,
        agent_name=exec_row.agent_name,
        attempt_number=exec_row.attempt_number,
        status=exec_row.status,
        started_at=exec_row.started_at,
        completed_at=exec_row.completed_at,
        duration_ms=exec_row.duration_ms,
        error_message=redact_text(exec_row.error_message) if exec_row.error_message else None,
        received_from=received_from,
        sent_to=sent_to,
        exchanges=[
            AdminHttpExchangeDetail(
                id=ex.id,
                method=ex.method,
                url=redact_url(ex.url),
                request_headers=redact_headers(ex.request_headers or {}),
                request_body=redact_text(decompress_text(ex.request_body_compressed)),
                request_truncated=ex.request_truncated,
                response_status=ex.response_status,
                response_headers=redact_headers(ex.response_headers or {}),
                response_body=redact_text(decompress_text(ex.response_body_compressed)),
                response_truncated=ex.response_truncated,
                duration_ms=ex.duration_ms,
                created_at=ex.created_at,
            )
            for ex in exchanges_rows
        ],
        raw_tool_output=redact_text(decompress_text(output_row.raw_tool_output_compressed)) if output_row else "",
        raw_output_truncated=output_row.raw_output_truncated if output_row else False,
        parsed_findings=redact_json(output_row.parsed_findings) if output_row else [],
        error_detail=redact_text(output_row.error_detail) if output_row and output_row.error_detail else None,
    )


@router.get("/scans/{scan_id}/handoffs", response_model=PaginatedHandoffsResponse)
def list_scan_handoffs(
    scan_id: str,
    request: Request,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=100, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Paginated handoffs recorded for a scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    total = db.scalar(select(func.count(AgentHandoff.id)).where(AgentHandoff.scan_id == scan_id)) or 0
    rows = list(
        db.scalars(
            select(AgentHandoff)
            .where(AgentHandoff.scan_id == scan_id)
            .order_by(AgentHandoff.created_at.asc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )

    record_audit_log(
        db,
        user_id=current_user.id,
        user_email=current_user.email,
        action="raw_view",
        target_item=f"Agent handoffs, scan {scan_id[:8]}",
        ip_address=_client_ip(request),
        metadata={"scan_id": scan_id, "count": len(rows)},
    )
    db.commit()

    items: list[AdminHandoffItem] = []
    for h in rows:
        src_def = AGENT_REGISTRY.get(h.source_agent)
        tgt_def = AGENT_REGISTRY.get(h.target_agent)
        items.append(
            AdminHandoffItem(
                id=h.id,
                scan_id=h.scan_id,
                source_agent=h.source_agent,
                source_agent_name=src_def.name if src_def else h.source_agent,
                target_agent=h.target_agent,
                target_agent_name=tgt_def.name if tgt_def else h.target_agent,
                data_type=h.data_type,
                item_count=h.item_count,
                payload=redact_text(decompress_text(h.payload_compressed)),
                payload_truncated=h.payload_truncated,
                created_at=h.created_at,
            )
        )
    return PaginatedHandoffsResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/scans/{scan_id}/export")
def export_scan_telemetry(
    scan_id: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Export redacted JSON bundle of all runs, HTTP exchanges, outputs, and handoffs for a scan."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    summary = _build_scan_summary(db, scan)
    execs = list(
        db.scalars(
            select(AgentExecution)
            .where(AgentExecution.scan_id == scan_id)
            .order_by(AgentExecution.agent_id.asc(), AgentExecution.attempt_number.asc())
        ).all()
    )
    exchanges = list(
        db.scalars(
            select(AgentHttpExchange)
            .where(AgentHttpExchange.scan_id == scan_id)
            .order_by(AgentHttpExchange.created_at.asc())
        ).all()
    )
    outputs = list(
        db.scalars(
            select(AgentOutput)
            .where(AgentOutput.scan_id == scan_id)
            .order_by(AgentOutput.agent_id.asc())
        ).all()
    )
    handoffs = list(
        db.scalars(
            select(AgentHandoff)
            .where(AgentHandoff.scan_id == scan_id)
            .order_by(AgentHandoff.created_at.asc())
        ).all()
    )

    record_audit_log(
        db,
        user_id=current_user.id,
        user_email=current_user.email,
        action="export",
        target_item=f"Scan telemetry JSON, scan {scan_id[:8]}",
        ip_address=_client_ip(request),
        metadata={"scan_id": scan_id},
    )
    db.commit()

    payload = {
        "scan": summary.model_dump(mode="json"),
        "runs": [
            {
                "agent_id": e.agent_id,
                "agent_name": e.agent_name,
                "attempt_number": e.attempt_number,
                "status": e.status,
                "started_at": e.started_at.isoformat() if e.started_at else None,
                "completed_at": e.completed_at.isoformat() if e.completed_at else None,
                "duration_ms": e.duration_ms,
                "findings_count": e.findings_count,
                "assets_discovered": e.assets_discovered,
                "error_message": redact_text(e.error_message) if e.error_message else None,
            }
            for e in execs
        ],
        "exchanges": [
            {
                "agent_id": ex.agent_id,
                "method": ex.method,
                "url": redact_url(ex.url),
                "request_headers": redact_headers(ex.request_headers or {}),
                "request_body": redact_text(decompress_text(ex.request_body_compressed)),
                "request_truncated": ex.request_truncated,
                "response_status": ex.response_status,
                "response_headers": redact_headers(ex.response_headers or {}),
                "response_body": redact_text(decompress_text(ex.response_body_compressed)),
                "response_truncated": ex.response_truncated,
                "duration_ms": ex.duration_ms,
            }
            for ex in exchanges
        ],
        "outputs": [
            {
                "agent_id": o.agent_id,
                "raw_tool_output": redact_text(decompress_text(o.raw_tool_output_compressed)),
                "raw_output_truncated": o.raw_output_truncated,
                "parsed_findings": redact_json(o.parsed_findings),
                "error_detail": redact_text(o.error_detail) if o.error_detail else None,
            }
            for o in outputs
        ],
        "handoffs": [
            {
                "source_agent": h.source_agent,
                "target_agent": h.target_agent,
                "data_type": h.data_type,
                "item_count": h.item_count,
                "payload": redact_text(decompress_text(h.payload_compressed)),
                "payload_truncated": h.payload_truncated,
            }
            for h in handoffs
        ],
    }
    return JSONResponse(
        content=payload,
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id[:8]}-telemetry.json"'},
    )


@router.get("/scans/{scan_id}/stream")
async def stream_scan_telemetry(
    scan_id: str,
    db: Session = Depends(get_db),
):
    """Server-Sent Events stream of scan status, agent runs, and handoffs."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    async def event_generator() -> AsyncGenerator[str, None]:
        for _ in range(30):
            db.expire_all()
            current_scan = db.get(Scan, scan_id)
            if current_scan is None:
                break
            runs = list(
                db.scalars(
                    select(AgentExecution)
                    .where(AgentExecution.scan_id == scan_id)
                    .order_by(AgentExecution.agent_id.asc())
                ).all()
            )
            handoffs_count = (
                db.scalar(select(func.count(AgentHandoff.id)).where(AgentHandoff.scan_id == scan_id)) or 0
            )
            snapshot = {
                "scan_id": scan_id,
                "status": current_scan.status,
                "runs": [
                    {
                        "agent_id": r.agent_id,
                        "status": r.status,
                        "duration_ms": r.duration_ms,
                        "findings_count": r.findings_count,
                    }
                    for r in runs
                ],
                "handoffs_count": handoffs_count,
            }
            yield f"event: telemetry\ndata: {json.dumps(snapshot)}\n\n"
            if current_scan.status in {"completed", "failed", "cancelled"}:
                break
            await asyncio.sleep(1.0)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@router.get("/users", response_model=PaginatedUsersResponse)
def list_users(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
):
    """Paginated list of users and their last active timestamps."""
    total = db.scalar(select(func.count(User.id))) or 0
    rows = list(
        db.scalars(
            select(User)
            .order_by(User.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    items: list[AdminUserItem] = []
    for u in rows:
        last_login = db.scalar(
            select(func.max(AuditLog.created_at)).where(
                AuditLog.user_id == u.id,
                AuditLog.action == "sign_in",
            )
        )
        items.append(
            AdminUserItem(
                id=u.id,
                email=u.email,
                role=u.role,
                is_active=u.is_active,
                created_at=u.created_at,
                updated_at=u.updated_at,
                last_active_at=last_login,
            )
        )
    return PaginatedUsersResponse(items=items, total=total, page=page, page_size=page_size)


@router.post("/users/invite", response_model=AdminUserItem, status_code=status.HTTP_201_CREATED)
def invite_user(
    payload: AdminUserInviteRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Invite/create a user with an assigned role (Tester, Reviewer, or Admin)."""
    normalized_email = str(payload.email).strip().lower()
    if db.scalar(select(User).where(User.email == normalized_email)) is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists.")

    stored_role = "user" if payload.role == "tester" else payload.role
    user = User(
        email=normalized_email,
        password_hash=hash_password(payload.password),
        role=stored_role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    role_display = "Tester" if stored_role == "user" else stored_role.title()
    record_audit_log(
        db,
        user_id=current_user.id,
        user_email=current_user.email,
        action="role_change",
        target_item=f"{user.email} invited as {role_display}",
        ip_address=_client_ip(request),
        metadata={"target_user_id": user.id, "role": stored_role},
    )
    db.commit()
    db.refresh(user)
    return AdminUserItem(
        id=user.id,
        email=user.email,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
        updated_at=user.updated_at,
        last_active_at=None,
    )


def _active_admin_count(db: Session) -> int:
    return (
        db.scalar(
            select(func.count(User.id)).where(User.role == "admin", User.is_active.is_(True))
        )
        or 0
    )


@router.patch("/users/{user_id}/role", response_model=AdminUserItem)
def update_user_role(
    user_id: str,
    payload: AdminUserRoleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Update a user's role while protecting the last active admin."""
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    new_role = "user" if payload.role == "tester" else payload.role
    if user.role == "admin" and user.is_active and new_role != "admin":
        if _active_admin_count(db) <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot demote the last active admin.",
            )

    old_role = user.role
    user.role = new_role
    role_display = "Tester" if new_role == "user" else new_role.title()
    record_audit_log(
        db,
        user_id=current_user.id,
        user_email=current_user.email,
        action="role_change",
        target_item=f"{user.email} set to {role_display}",
        ip_address=_client_ip(request),
        metadata={"target_user_id": user.id, "old_role": old_role, "new_role": new_role},
    )
    db.commit()
    db.refresh(user)
    return AdminUserItem(
        id=user.id,
        email=user.email,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
        updated_at=user.updated_at,
        last_active_at=None,
    )


@router.patch("/users/{user_id}/status", response_model=AdminUserItem)
def update_user_status(
    user_id: str,
    payload: AdminUserStatusUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
):
    """Enable or disable a user account while protecting the last active admin."""
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if user.role == "admin" and user.is_active and not payload.is_active:
        if _active_admin_count(db) <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot disable the last active admin.",
            )

    user.is_active = payload.is_active
    status_label = "enabled" if payload.is_active else "disabled"
    record_audit_log(
        db,
        user_id=current_user.id,
        user_email=current_user.email,
        action="role_change",
        target_item=f"{user.email} {status_label}",
        ip_address=_client_ip(request),
        metadata={"target_user_id": user.id, "is_active": payload.is_active},
    )
    db.commit()
    db.refresh(user)
    return AdminUserItem(
        id=user.id,
        email=user.email,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
        updated_at=user.updated_at,
        last_active_at=None,
    )


@router.get("/audit-logs", response_model=PaginatedAuditLogsResponse)
def list_audit_logs(
    action: str | None = Query(default=None),
    q: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
):
    """Paginated read-only audit log list."""
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))
    if action and action != "all":
        stmt = stmt.where(AuditLog.action == action)
        count_stmt = count_stmt.where(AuditLog.action == action)
    if q and q.strip():
        like = f"%{q.strip()}%"
        cond = or_(AuditLog.user_email.ilike(like), AuditLog.target_item.ilike(like))
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.scalar(count_stmt) or 0
    rows = list(
        db.scalars(
            stmt.order_by(AuditLog.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return PaginatedAuditLogsResponse(
        items=[AdminAuditLogItem.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("/retention/cleanup", response_model=AdminRetentionCleanupResponse)
def run_retention_cleanup(
    retention_days: int | None = Query(default=None, ge=1, le=365),
    db: Session = Depends(get_db),
):
    """Delete raw exchanges, outputs, and handoffs older than retention_days (default 30)."""
    days = retention_days if retention_days is not None else settings.raw_data_retention_days
    counts = purge_expired_raw_data(db, retention_days=days)
    return AdminRetentionCleanupResponse(retention_days=days, **counts)
