"""Kill switch: the signed lift of a stop

Revision ID: a4c6e8f0b2d1
Revises: b7d9f1a3c5e8

Lifting a stop is signed with the administrator's session key, certified by
their passkey, like a release from quarantine; the proof is kept with the
event. Stops lifted before this, and stops ended because their agent was
retired, have none.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "a4c6e8f0b2d1"
down_revision = "b7d9f1a3c5e8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("kill_switch_events", sa.Column("lift_proof", postgresql.JSONB(none_as_null=True), nullable=True))


def downgrade() -> None:
    op.drop_column("kill_switch_events", "lift_proof")
