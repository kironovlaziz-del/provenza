"""The signed stop, kept with its kill-switch event

Revision ID: b4c8e1f6a295
Revises: e7b2d5c80f41
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "b4c8e1f6a295"
down_revision = "e7b2d5c80f41"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("kill_switch_events", sa.Column("engage_proof", JSONB(none_as_null=True)))


def downgrade():
    op.drop_column("kill_switch_events", "engage_proof")
