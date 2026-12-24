"""What a sensor says of the organization's own places on its host

Revision ID: c5f1a8e3d072
Revises: a7d4e1b9c638
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "c5f1a8e3d072"
down_revision = "a7d4e1b9c638"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("egress_sensors", sa.Column("places", JSONB()))


def downgrade():
    op.drop_column("egress_sensors", "places")
