"""Stop receipts: enforcement points acknowledge a stop, signed

Revision ID: 55be1e8e80e5
Revises: b7d2f4a6c8e0

An egress sensor gets a key of its own (generated on its host, registered
once), as an egress proxy already has. A stop notes which sensors and
proxies it is expected to reach (stop_acknowledgements); each answers with
a statement signed by its own key; the stop's receipt, made when every one
answered or ACK_SECONDS after the stop, is sealed in the audit log. Stops
made before have no receipt.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "55be1e8e80e5"
down_revision = "b7d2f4a6c8e0"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("egress_sensors", sa.Column("public_key", sa.Text()))
    op.add_column("egress_sensors", sa.Column("key_registered_at", sa.DateTime(timezone=True)))
    op.add_column("kill_switch_events", sa.Column("receipt_due_at", sa.DateTime(timezone=True)))
    op.add_column("kill_switch_events", sa.Column("receipt", JSONB))
    op.add_column("kill_switch_events", sa.Column("receipt_audit_id", sa.Integer()))
    op.create_index("ix_kill_switch_receipt_due", "kill_switch_events", ["receipt_due_at"],
                    postgresql_where=sa.text("receipt IS NULL AND receipt_due_at IS NOT NULL"))
    op.create_table(
        "stop_acknowledgements",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("org_id", sa.Integer(), sa.ForeignKey("organizations.id"), nullable=False, index=True),
        sa.Column("event_id", sa.Integer(), sa.ForeignKey("kill_switch_events.id", ondelete="CASCADE"),
                  nullable=False, index=True),
        sa.Column("point", sa.String(16), nullable=False),
        sa.Column("point_id", sa.Integer(), nullable=False),
        sa.Column("point_name", sa.String(255)),
        sa.Column("status", sa.String(16), nullable=False, server_default="expected"),
        sa.Column("public_key", sa.Text()),
        sa.Column("key_fingerprint", sa.String(60)),
        sa.Column("statement", JSONB),
        sa.Column("signature", sa.Text()),
        sa.Column("received_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("event_id", "point", "point_id", name="uq_stop_ack_point"),
        sa.CheckConstraint("point IN ('egress_sensor', 'egress_proxy')", name="ck_stop_ack_point"),
        sa.CheckConstraint("status IN ('expected', 'acknowledged', 'late', 'no_key')", name="ck_stop_ack_status"),
    )


def downgrade():
    op.drop_table("stop_acknowledgements")
    op.drop_index("ix_kill_switch_receipt_due", table_name="kill_switch_events")
    for col in ("receipt_audit_id", "receipt", "receipt_due_at"):
        op.drop_column("kill_switch_events", col)
    for col in ("key_registered_at", "public_key"):
        op.drop_column("egress_sensors", col)
