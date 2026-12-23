"""API routes for user appearance and scan limit settings."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.user import User
from app.models.user_settings import UserSettings
from app.schemas.settings import UserSettingsResponse, UserSettingsUpdate


router = APIRouter(
    prefix="/settings",
    tags=["Settings"],
    dependencies=[Depends(get_current_user)],
)


def _get_or_create_settings(db: Session, user_id: str) -> UserSettings:
    record = db.get(UserSettings, user_id)
    if record is None:
        record = UserSettings(user_id=user_id)
        db.add(record)
        db.commit()
        db.refresh(record)
    return record


@router.get("", response_model=UserSettingsResponse)
def get_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Retrieve the authenticated user's persisted preferences."""
    return _get_or_create_settings(db, current_user.id)


@router.put("", response_model=UserSettingsResponse)
def update_settings(
    payload: UserSettingsUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Update the authenticated user's appearance and scan limit preferences."""
    record = _get_or_create_settings(db, current_user.id)
    if payload.appearance is not None:
        record.appearance = payload.appearance
    if payload.requests_per_second is not None:
        record.requests_per_second = payload.requests_per_second
    if payload.http_timeout_seconds is not None:
        record.http_timeout_seconds = payload.http_timeout_seconds
    if payload.retries is not None:
        record.retries = payload.retries
    record.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(record)
    return record
