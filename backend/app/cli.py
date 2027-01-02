"""Server-side CLI commands for PENTURION administration."""

from __future__ import annotations

import argparse
import sys

from sqlalchemy import select

from app.core.database import SessionLocal
from app.core.security import hash_password
from app.models.user import User


def create_admin(email: str, password: str) -> User:
    """Create the initial admin account (or promote an existing user via CLI)."""
    normalized = email.strip().lower()
    if not normalized or "@" not in normalized:
        raise ValueError("A valid email address is required.")
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters.")

    db = SessionLocal()
    try:
        user = db.scalar(select(User).where(User.email == normalized))
        if user is not None:
            user.role = "admin"
            user.is_active = True
            user.password_hash = hash_password(password)
        else:
            user = User(
                email=normalized,
                password_hash=hash_password(password),
                role="admin",
                is_active=True,
            )
            db.add(user)
        db.commit()
        db.refresh(user)
        return user
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PENTURION server CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    admin_cmd = sub.add_parser("create-admin", help="Create or promote an admin user")
    admin_cmd.add_argument("--email", required=True, help="Admin email address")
    admin_cmd.add_argument("--password", required=True, help="Admin password (min 8 chars)")

    args = parser.parse_args(argv)
    if args.command == "create-admin":
        user = create_admin(args.email, args.password)
        print(f"Admin account ready: {user.email} (id={user.id}, role={user.role})")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
