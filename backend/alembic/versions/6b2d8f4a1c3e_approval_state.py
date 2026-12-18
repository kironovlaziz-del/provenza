"""Approval vs state: an approval is given for a call in exactly the state it depends on

Revision ID: 6b2d8f4a1c3e
Revises: 4430c4b031d9

A call can come with the state it depends on (a balance, a record's
version): the check keeps it and its hash, the person approves the call in
that state (its hash is in the signed approval), and the repeat must come in
the same state - else the approval is void ("state_changed") and the call
waits for a person again (app/pvp/approvals.py).
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "6b2d8f4a1c3e"
down_revision = "4430c4b031d9"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("agent_action_checks", sa.Column("state", JSONB))
    op.add_column("agent_action_checks", sa.Column("state_sha256", sa.String(64)))
    op.add_column("agent_action_checks", sa.Column("state_by", sa.String(20)))
    op.add_column("agent_action_approvals", sa.Column("state_sha256", sa.String(64)))
    op.add_column("agent_action_approvals", sa.Column("void_reason", sa.String(40)))
    op.add_column("agent_action_approvals", sa.Column("voided_at", sa.DateTime(timezone=True)))


def downgrade():
    op.drop_column("agent_action_approvals", "voided_at")
    op.drop_column("agent_action_approvals", "void_reason")
    op.drop_column("agent_action_approvals", "state_sha256")
    op.drop_column("agent_action_checks", "state_by")
    op.drop_column("agent_action_checks", "state_sha256")
    op.drop_column("agent_action_checks", "state")
