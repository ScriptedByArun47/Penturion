"""API routes for authorized scan management."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.agent_execution import AgentExecution
from app.models.user import User
from app.schemas.scan import AgentExecutionResponse, ScanCreate, ScanResponse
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

    return list_scans(db=db, owner_id=current_user.id)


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
    scan = get_scan(db=db, scan_id=scan_id, owner_id=current_user.id)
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