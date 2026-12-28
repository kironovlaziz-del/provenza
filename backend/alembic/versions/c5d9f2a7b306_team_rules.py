"""rules a team keeps for itself, beside the ones an administrator set

Revision ID: c5d9f2a7b306
Revises: b4c8e1f6a295

Every level there is stays an administrator's; a team's own exist only once
somebody writes them (docs/policy-hierarchy.md).
"""
import sqlalchemy as sa
from alembic import op

revision = "c5d9f2a7b306"
down_revision = "b4c8e1f6a295"
branch_labels = None
depends_on = None


def _indexes(columns):
    for scope in ("team", "agent"):
        op.drop_index(f"uq_policy_layers_{scope}", table_name="policy_layers")
        op.create_index(f"uq_policy_layers_{scope}", "policy_layers", [f"{scope}_id", *columns], unique=True,
                        postgresql_where=sa.text(f"scope = '{scope}'"))


def upgrade():
    op.add_column("policy_layers", sa.Column("by_team", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_check_constraint("ck_policy_layers_by_team", "policy_layers", "NOT (by_team AND scope = 'org')")
    _indexes(["by_team"])


def downgrade():
    op.execute("DELETE FROM policy_layers WHERE by_team")
    _indexes([])
    op.drop_constraint("ck_policy_layers_by_team", "policy_layers")
    op.drop_column("policy_layers", "by_team")
