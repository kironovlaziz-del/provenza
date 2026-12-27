"""Who added an agent, and who answers for it, signed

Revision ID: e7b2d5c80f41
Revises: c5f1a8e3d072
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "e7b2d5c80f41"
down_revision = "c5f1a8e3d072"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "agent_signatures",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("org_id", sa.Integer(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("kind", sa.String(12), nullable=False),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("enrollment_id", sa.Integer(), sa.ForeignKey("agent_enrollments.id"), unique=True),
        sa.Column("agent_id", sa.Integer(), sa.ForeignKey("agents.id")),
        sa.Column("signed", JSONB(), nullable=False),
        sa.Column("statement_sha256", sa.String(64), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("(kind = 'enrollment' AND enrollment_id IS NOT NULL AND agent_id IS NULL) OR "
                           "(kind = 'owner' AND agent_id IS NOT NULL AND enrollment_id IS NULL)",
                           name="ck_agent_signatures_kind"),
    )
    op.create_index("ix_agent_signatures_org_id", "agent_signatures", ["org_id"])
    op.create_index("ix_agent_signatures_agent_id", "agent_signatures", ["agent_id"])
    op.execute("CREATE TRIGGER agent_signatures_append_only BEFORE UPDATE OR DELETE ON agent_signatures "
               "FOR EACH ROW EXECUTE FUNCTION provenza_audit_append_only()")
    op.execute("CREATE TRIGGER agent_signatures_no_truncate BEFORE TRUNCATE ON agent_signatures "
               "FOR EACH STATEMENT EXECUTE FUNCTION provenza_audit_append_only()")
    # a signature from before the owner last changed says nothing of the owner now
    op.add_column("agents", sa.Column("owner_changed_at", sa.DateTime(timezone=True)))
    op.add_column("agent_identity_settings", sa.Column(
        "require_signed_enrollment", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade():
    op.drop_column("agent_identity_settings", "require_signed_enrollment")
    op.drop_column("agents", "owner_changed_at")
    op.execute("DROP TRIGGER IF EXISTS agent_signatures_append_only ON agent_signatures")
    op.execute("DROP TRIGGER IF EXISTS agent_signatures_no_truncate ON agent_signatures")
    op.drop_table("agent_signatures")
