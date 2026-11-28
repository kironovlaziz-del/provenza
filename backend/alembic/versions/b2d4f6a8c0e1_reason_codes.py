"""Stable reason codes, and the argument rules a check checked

Revision ID: b2d4f6a8c0e1
Revises: 9a5c3e7b1d42

  * agent_actions.reason_code       - the stable code of the verdict (app/core/reason_codes.py)
  * agent_action_checks.reason_code - the same, for the check
  * agent_action_checks.checked     - the argument rules checked: [{policy, tool, arg, op, limit,
                                      effect, outcome}] - never the values
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "b2d4f6a8c0e1"
down_revision = "9a5c3e7b1d42"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("agent_actions", sa.Column("reason_code", sa.String(40), nullable=True))
    op.add_column("agent_action_checks", sa.Column("reason_code", sa.String(40), nullable=True))
    op.add_column("agent_action_checks", sa.Column("checked", postgresql.JSONB(), nullable=True))


def downgrade():
    op.drop_column("agent_action_checks", "checked")
    op.drop_column("agent_action_checks", "reason_code")
    op.drop_column("agent_actions", "reason_code")
