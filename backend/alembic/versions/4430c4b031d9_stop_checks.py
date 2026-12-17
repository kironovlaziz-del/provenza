"""Stop checks: "is it still stopped?", answered with a fresh nonce

Revision ID: 4430c4b031d9
Revises: 55be1e8e80e5

Whoever checks a stop sends a nonce of their own; each enforcement point
the stop reached answers, signed with its own key, naming that nonce and
what it holds now (RFC 9334, nonce-based freshness). The result is sealed
in the audit log (services/stop_receipt.py).
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "4430c4b031d9"
down_revision = "55be1e8e80e5"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "stop_checks",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("org_id", sa.Integer(), sa.ForeignKey("organizations.id"), nullable=False, index=True),
        sa.Column("event_id", sa.Integer(), sa.ForeignKey("kill_switch_events.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("nonce", sa.String(100), nullable=False),
        sa.Column("requested_by", sa.Integer(), sa.ForeignKey("users.id")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expected", JSONB, nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("answers", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("result", JSONB),
        sa.Column("result_audit_id", sa.Integer()),
        sa.UniqueConstraint("event_id", "nonce", name="uq_stop_check_nonce"),
    )
    op.create_index("ix_stop_checks_open", "stop_checks", ["due_at"], postgresql_where=sa.text("result IS NULL"))


def downgrade():
    op.drop_index("ix_stop_checks_open", table_name="stop_checks")
    op.drop_table("stop_checks")
