"""add cvss_score and cvss_vector to findings

Revision ID: c8a1b2d3e4f5
Revises: ef5f41236fdf
Create Date: 2026-12-22 12:08:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "c8a1b2d3e4f5"
down_revision: Union[str, Sequence[str], None] = "ef5f41236fdf"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("findings", sa.Column("cvss_score", sa.Float(), nullable=True))
    op.add_column(
        "findings", sa.Column("cvss_vector", sa.String(length=120), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("findings", "cvss_vector")
    op.drop_column("findings", "cvss_score")
