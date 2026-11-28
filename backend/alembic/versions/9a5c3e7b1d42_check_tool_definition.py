"""The tool's definition as a call was checked, for the action's evidence

Revision ID: 9a5c3e7b1d42
Revises: 8e4a2c9d5b17

  * agent_action_checks.tool_digest        - the digest the check was given (SHA-256 hex)
  * agent_action_checks.tool_digest_by     - who obtained it: a gateway, an egress proxy, or "agent"
  * agent_action_checks.tool_pinned_digest - the digest pinned in the Tool Registry at that moment
"""
import sqlalchemy as sa
from alembic import op

revision = "9a5c3e7b1d42"
down_revision = "8e4a2c9d5b17"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("agent_action_checks", sa.Column("tool_digest", sa.String(64), nullable=True))
    op.add_column("agent_action_checks", sa.Column("tool_digest_by", sa.String(20), nullable=True))
    op.add_column("agent_action_checks", sa.Column("tool_pinned_digest", sa.String(64), nullable=True))


def downgrade():
    op.drop_column("agent_action_checks", "tool_pinned_digest")
    op.drop_column("agent_action_checks", "tool_digest_by")
    op.drop_column("agent_action_checks", "tool_digest")
