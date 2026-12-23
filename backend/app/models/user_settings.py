"""SQLAlchemy model for per-user application settings."""

from datetime import datetime, timezone

from sqlalchemy import DateTime, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class UserSettings(Base):
    """Persisted UI appearance and scan rate-limit preferences per user."""

    __tablename__ = "user_settings"

    user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )
    appearance: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="dark",
    )
    requests_per_second: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=10,
    )
    http_timeout_seconds: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=30,
    )
    retries: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=2,
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
