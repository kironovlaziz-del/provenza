"""A note about each agent

Revision ID: ex0001
"""

import sqlalchemy as sa
from alembic import op

revision = "ex0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "example_notes",
        sa.Column("agent_id", sa.Integer(), sa.ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("org_id", sa.Integer(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
    )
    op.create_index("ix_example_notes_org_id", "example_notes", ["org_id"])


def downgrade():
    op.drop_table("example_notes")
