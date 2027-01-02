"""add admin telemetry, handoffs, and audit_logs tables

Revision ID: d9e2f3a4b5c6
Revises: c8a1b2d3e4f5
Create Date: 2027-01-02 10:40:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = "d9e2f3a4b5c6"
down_revision: Union[str, Sequence[str], None] = "c8a1b2d3e4f5"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "agent_http_exchanges",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("agent_id", sa.String(length=10), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("request_headers", sa.JSON(), nullable=False),
        sa.Column("request_body_compressed", sa.LargeBinary(), nullable=True),
        sa.Column("request_truncated", sa.Boolean(), nullable=False),
        sa.Column("response_status", sa.Integer(), nullable=True),
        sa.Column("response_headers", sa.JSON(), nullable=False),
        sa.Column("response_body_compressed", sa.LargeBinary(), nullable=True),
        sa.Column("response_truncated", sa.Boolean(), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_agent_http_exchanges_scan_id", "agent_http_exchanges", ["scan_id"])
    op.create_index("ix_agent_http_exchanges_agent_id", "agent_http_exchanges", ["agent_id"])
    op.create_index("ix_agent_http_exchanges_created_at", "agent_http_exchanges", ["created_at"])

    op.create_table(
        "agent_outputs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("agent_id", sa.String(length=10), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("raw_tool_output_compressed", sa.LargeBinary(), nullable=True),
        sa.Column("raw_output_truncated", sa.Boolean(), nullable=False),
        sa.Column("parsed_findings", sa.JSON(), nullable=False),
        sa.Column("error_detail", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_agent_outputs_scan_id", "agent_outputs", ["scan_id"])
    op.create_index("ix_agent_outputs_agent_id", "agent_outputs", ["agent_id"])
    op.create_index("ix_agent_outputs_created_at", "agent_outputs", ["created_at"])

    op.create_table(
        "agent_handoffs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("source_agent", sa.String(length=10), nullable=False),
        sa.Column("target_agent", sa.String(length=10), nullable=False),
        sa.Column("data_type", sa.String(length=80), nullable=False),
        sa.Column("item_count", sa.Integer(), nullable=False),
        sa.Column("payload_compressed", sa.LargeBinary(), nullable=True),
        sa.Column("payload_truncated", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_agent_handoffs_scan_id", "agent_handoffs", ["scan_id"])
    op.create_index("ix_agent_handoffs_source_agent", "agent_handoffs", ["source_agent"])
    op.create_index("ix_agent_handoffs_target_agent", "agent_handoffs", ["target_agent"])
    op.create_index("ix_agent_handoffs_created_at", "agent_handoffs", ["created_at"])

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=True),
        sa.Column("user_email", sa.String(length=254), nullable=False),
        sa.Column("action", sa.String(length=40), nullable=False),
        sa.Column("target_item", sa.Text(), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_logs_user_id", "audit_logs", ["user_id"])
    op.create_index("ix_audit_logs_user_email", "audit_logs", ["user_email"])
    op.create_index("ix_audit_logs_action", "audit_logs", ["action"])
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_audit_logs_created_at", table_name="audit_logs")
    op.drop_index("ix_audit_logs_action", table_name="audit_logs")
    op.drop_index("ix_audit_logs_user_email", table_name="audit_logs")
    op.drop_index("ix_audit_logs_user_id", table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_index("ix_agent_handoffs_created_at", table_name="agent_handoffs")
    op.drop_index("ix_agent_handoffs_target_agent", table_name="agent_handoffs")
    op.drop_index("ix_agent_handoffs_source_agent", table_name="agent_handoffs")
    op.drop_index("ix_agent_handoffs_scan_id", table_name="agent_handoffs")
    op.drop_table("agent_handoffs")

    op.drop_index("ix_agent_outputs_created_at", table_name="agent_outputs")
    op.drop_index("ix_agent_outputs_agent_id", table_name="agent_outputs")
    op.drop_index("ix_agent_outputs_scan_id", table_name="agent_outputs")
    op.drop_table("agent_outputs")

    op.drop_index("ix_agent_http_exchanges_created_at", table_name="agent_http_exchanges")
    op.drop_index("ix_agent_http_exchanges_agent_id", table_name="agent_http_exchanges")
    op.drop_index("ix_agent_http_exchanges_scan_id", table_name="agent_http_exchanges")
    op.drop_table("agent_http_exchanges")
