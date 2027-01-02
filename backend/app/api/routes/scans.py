"""API routes for authorized scan management."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.agent_execution import AgentExecution
from app.models.discovered_asset import DiscoveredAsset
from app.models.finding import Finding
from app.models.target import Target
from app.models.user import User
from app.scanners.registry import AGENT_REGISTRY
from app.schemas.scan import (
    AgentExecutionResponse,
    CoverageHostCell,
    ScanCompareFindingItem,
    ScanCompareResponse,
    ScanCoverageResponse,
    ScanCreate,
    ScanResponse,
)
from app.services.scan_service import (
    ScanAuthorizationError,
    ScanLifecycleError,
    create_scan,
    get_scan,
    list_scans,
    request_scan_cancellation,
)


router = APIRouter(
    prefix="/scans",
    tags=["Scans"],
    dependencies=[Depends(get_current_user)],
)


@router.get("", response_model=list[ScanResponse])
def get_scans(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List scans requested by the authenticated user."""

    return list_scans(
        db=db,
        owner_id=current_user.id,
        include_all=current_user.role in {"reviewer", "admin"},
    )


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan_details(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve a scan belonging to the authenticated user."""

    scan = get_scan(
        db=db,
        scan_id=scan_id,
        owner_id=current_user.id,
        include_all=current_user.role in {"reviewer", "admin"},
    )

    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found",
        )

    return scan


@router.get("/{scan_id}/executions", response_model=list[AgentExecutionResponse])
def get_scan_agent_executions(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """List per-agent execution timeline records for an owned scan."""
    scan = get_scan(
        db=db,
        scan_id=scan_id,
        owner_id=current_user.id,
        include_all=current_user.role in {"reviewer", "admin"},
    )
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found",
        )

    statement = (
        select(AgentExecution)
        .where(AgentExecution.scan_id == scan_id)
        .order_by(AgentExecution.agent_id.asc(), AgentExecution.attempt_number.asc())
    )
    return list(db.scalars(statement).all())


def _count_severities(findings: list[Finding]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for f in findings:
        k = f.severity.lower()
        counts[k] = counts.get(k, 0) + 1
    return counts


@router.get("/{scan_id}/compare", response_model=ScanCompareResponse)
def compare_scans(
    scan_id: str,
    baseline_scan_id: str = Query(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Compare findings between a baseline scan and the current scan."""
    is_rev = current_user.role in {"reviewer", "admin"}
    current = get_scan(db=db, scan_id=scan_id, owner_id=current_user.id, include_all=is_rev)
    baseline = get_scan(db=db, scan_id=baseline_scan_id, owner_id=current_user.id, include_all=is_rev)
    if current is None or baseline is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found",
        )

    curr_findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all())
    base_findings = list(db.scalars(select(Finding).where(Finding.scan_id == baseline_scan_id)).all())

    def _sig(f: Finding) -> tuple[str, str]:
        return (f.title.strip().lower(), f.scanner_name.strip().lower())

    curr_map = {_sig(f): f for f in curr_findings}
    base_map = {_sig(f): f for f in base_findings}

    items: list[ScanCompareFindingItem] = []
    new_count = 0
    fixed_count = 0
    still_open_count = 0

    for sig, f in curr_map.items():
        if sig not in base_map:
            new_count += 1
            items.append(
                ScanCompareFindingItem(
                    change="new",
                    title=f.title,
                    severity=f.severity,
                    scanner_name=f.scanner_name,
                    in_baseline=False,
                    in_current=True,
                )
            )
        else:
            still_open_count += 1
            items.append(
                ScanCompareFindingItem(
                    change="still_open",
                    title=f.title,
                    severity=f.severity,
                    scanner_name=f.scanner_name,
                    in_baseline=True,
                    in_current=True,
                )
            )

    for sig, f in base_map.items():
        if sig not in curr_map:
            fixed_count += 1
            items.append(
                ScanCompareFindingItem(
                    change="fixed",
                    title=f.title,
                    severity=f.severity,
                    scanner_name=f.scanner_name,
                    in_baseline=True,
                    in_current=False,
                )
            )

    order = {"new": 0, "fixed": 1, "still_open": 2}
    items.sort(key=lambda it: (order[it.change], it.title.lower()))

    return ScanCompareResponse(
        baseline_scan_id=baseline_scan_id,
        current_scan_id=scan_id,
        new_count=new_count,
        fixed_count=fixed_count,
        still_open_count=still_open_count,
        severity_before=_count_severities(base_findings),
        severity_now=_count_severities(curr_findings),
        items=items,
    )


@router.get("/{scan_id}/coverage", response_model=ScanCoverageResponse)
def get_scan_coverage(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Build an agent-by-host coverage matrix and gap report for an owned scan."""
    scan = get_scan(
        db=db,
        scan_id=scan_id,
        owner_id=current_user.id,
        include_all=current_user.role in {"reviewer", "admin"},
    )
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found",
        )

    target = db.get(Target, scan.target_id)
    target_val = target.value if target else scan.target_id

    executions = list(
        db.scalars(
            select(AgentExecution)
            .where(AgentExecution.scan_id == scan_id)
            .order_by(AgentExecution.agent_id.asc())
        ).all()
    )
    exec_map = {ex.agent_id: ex for ex in executions}

    assets = list(
        db.scalars(
            select(DiscoveredAsset).where(DiscoveredAsset.scan_id == scan_id)
        ).all()
    )
    hosts: list[str] = [target_val]
    for a in assets:
        if a.asset_type in {"subdomain", "domain"} and a.value not in hosts:
            hosts.append(a.value)
        if len(hosts) >= 6:
            break

    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all())
    findings_by_agent: dict[str, int] = {}
    for f in findings:
        findings_by_agent[f.scanner_name] = findings_by_agent.get(f.scanner_name, 0) + 1

    agent_ids = sorted(AGENT_REGISTRY.keys())
    cells: list[CoverageHostCell] = []
    failed_count = 0
    skipped_count = 0
    tested_count = 0

    for agent_id in agent_ids:
        agent_def = AGENT_REGISTRY[agent_id]
        ex = exec_map.get(agent_id)
        f_count = findings_by_agent.get(agent_id, 0)
        for host in hosts:
            if ex is None:
                cell_status = "skipped"
                skipped_count += 1
                err_msg = "Not executed in this scan profile"
            elif ex.status == "failed":
                cell_status = "failed"
                failed_count += 1
                err_msg = ex.error_message or "Execution failed"
            elif f_count > 0 or ex.findings_count > 0:
                cell_status = "findings"
                tested_count += 1
                err_msg = None
            else:
                cell_status = "tested"
                tested_count += 1
                err_msg = None

            cells.append(
                CoverageHostCell(
                    agent_id=agent_id,
                    agent_name=agent_def.name,
                    host=host,
                    status=cell_status,
                    findings_count=max(f_count, ex.findings_count if ex else 0),
                    error_message=err_msg,
                )
            )

    total_cells = max(1, len(cells))
    completed_pct = round((tested_count / total_cells) * 100)

    not_covered: list[str] = []
    if not (target and target.has_auth_headers):
        not_covered.append("Login and session handling (unauthenticated scan)")
        not_covered.append("Two-user Access Control / IDOR")
    if scan.scan_type == "web":
        not_covered.append("Full 19-agent pipeline (Web profile ran HTTP headers only)")
    if "A17" not in exec_map:
        not_covered.append("Active parameter fuzzing (Open Redirect / SSRF / SSTI)")
    if "A18" not in exec_map:
        not_covered.append("SQL Injection detection (Error / Boolean / Time-based)")
    if "A19" not in exec_map:
        not_covered.append("XSS detection (Reflected / Stored / DOM-based)")

    return ScanCoverageResponse(
        scan_id=scan_id,
        target=target_val,
        hosts=hosts,
        agents=agent_ids,
        completed_pct=completed_pct,
        failed_count=failed_count,
        skipped_count=skipped_count,
        cells=cells,
        not_covered=not_covered,
    )

@router.post(
    "",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_new_scan(
    scan_data: ScanCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Create a queued scan for an approved target."""

    try:
        scan = create_scan(
            db=db,
            target_id=scan_data.target_id,
            owner_id=current_user.id,
            authorization_request_id=scan_data.authorization_request_id,
            scan_type=scan_data.scan_type,
            crawl_depth=scan_data.crawl_depth,
            max_crawl_urls=scan_data.max_crawl_urls,
            auth_headers=scan_data.auth_headers,
            secondary_auth_headers=scan_data.secondary_auth_headers,
            login_config=scan_data.login_config.model_dump() if scan_data.login_config else None,
        )
        return scan

    except ScanAuthorizationError as exc:
        message = str(exc)

        if message == "Target authorization must be approved before scanning":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=message,
            ) from exc

        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target not found",
        ) from exc

@router.post(
    "/{scan_id}/cancel",
    response_model=ScanResponse,
    status_code=status.HTTP_200_OK,
)
def cancel_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Request cancellation of an owned scan."""

    try:
        scan = request_scan_cancellation(
            db=db,
            scan_id=scan_id,
            owner_id=current_user.id,
        )

        if scan is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scan not found",
            )

        return scan

    except ScanLifecycleError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc