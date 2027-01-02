"""API endpoints for authorization requests."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user, require_reviewer
from app.services.telemetry_service import record_audit_log
from app.core.database import get_db
from app.models.user import User
from app.schemas.authorization import (
    AuthorizationRequestCreate,
    AuthorizationRequestResponse,
    AuthorizationReview,
)
from app.services.authorization_scope import AuthorizationScopeError
from app.services import authorization_service

router = APIRouter(
    prefix="/authorization-requests",
    tags=["Authorization"],
    dependencies=[Depends(get_current_user)],
)


@router.post(
    "",
    response_model=AuthorizationRequestResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_request(
    request_data: AuthorizationRequestCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        return authorization_service.create_authorization_request(
            db=db,
            request_data=request_data,
            requester_email=current_user.email,
            owner_id=current_user.id,
        )
    except AuthorizationScopeError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@router.get(
    "",
    response_model=list[AuthorizationRequestResponse],
)
def list_requests(
    target_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return authorization_service.list_authorization_requests(
        db=db,
        owner_id=current_user.id,
        target_id=target_id,
        include_all=current_user.role in {"reviewer", "admin"},
    )


@router.get(
    "/{request_id}",
    response_model=AuthorizationRequestResponse,
)
def get_request(
    request_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    request = authorization_service.get_authorization_request(
        db=db,
        request_id=request_id,
        owner_id=current_user.id,
        include_all=current_user.role in {"reviewer", "admin"},
    )

    if request is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Authorization request not found",
        )

    return request


@router.patch(
    "/{request_id}/review",
    response_model=AuthorizationRequestResponse,
)
def review_request(
    request_id: str,
    review_data: AuthorizationReview,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_reviewer),
):
    try:
        request = authorization_service.review_authorization_request(
            db=db,
            request_id=request_id,
            review_data=review_data,
            reviewed_by=current_user.id,
        )
    except ValueError as exc:
        message = str(exc)

        code = (
            status.HTTP_404_NOT_FOUND
            if message == "Target not found"
            else status.HTTP_409_CONFLICT
        )

        raise HTTPException(
            status_code=code,
            detail=message,
        ) from exc

    if request is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Authorization request not found",
        )

    record_audit_log(
        db,
        user_id=current_user.id,
        user_email=current_user.email,
        action="approval",
        target_item=f"Authorization {request.status}: {request.requested_scope}",
        ip_address=http_request.client.host if http_request.client else None,
        metadata={"request_id": request.id, "target_id": request.target_id, "decision": request.status},
    )
    db.commit()

    return request

@router.patch(
    "/{request_id}/revoke",
    response_model=AuthorizationRequestResponse,
)
def revoke_request(
    request_id: str,
    http_request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_reviewer),
):
    try:
        request = authorization_service.revoke_authorization_request(
            db=db,
            request_id=request_id,
            revoked_by=current_user.id,
        )

    except ValueError as exc:
        message = str(exc)

        code = (
            status.HTTP_404_NOT_FOUND
            if message == "Target not found"
            else status.HTTP_409_CONFLICT
        )

        raise HTTPException(
            status_code=code,
            detail=message,
        ) from exc

    if request is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Authorization request not found",
        )

    record_audit_log(
        db,
        user_id=current_user.id,
        user_email=current_user.email,
        action="approval",
        target_item=f"Authorization revoked: {request.requested_scope}",
        ip_address=http_request.client.host if http_request.client else None,
        metadata={"request_id": request.id, "target_id": request.target_id, "decision": "revoked"},
    )
    db.commit()

    return request