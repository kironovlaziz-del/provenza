"""Agent Manifest revocation list

Revision ID: 25085e8fd6f6
Revises: a4c6e8f0b2d1

A manifest is withdrawn before it expires when its agent stops being active
(a kill switch, quarantine, suspension, retirement) or a new manifest
replaces it. The list is append-only like the audit log; each entry is
written with an audit record that carries the signed revocation record. The
manifests of agents already stopped are revoked by the first sweep after the
upgrade (app/services/manifest_revocation.py), which signs them.
"""

import sqlalchemy as sa
from alembic import op

revision = "25085e8fd6f6"
down_revision = "a4c6e8f0b2d1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agent_manifest_revocations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("org_id", sa.Integer(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("agent_id", sa.Integer(), sa.ForeignKey("agents.id"), nullable=False),
        sa.Column("manifest_id", sa.String(36), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(32), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_by", sa.String(300), nullable=False),
        sa.Column("record_sha256", sa.String(64), nullable=False),
        sa.Column("prev_record_sha256", sa.String(64)),
        sa.Column("key_fingerprint", sa.String(80), nullable=False),
        sa.Column("signature", sa.String(100), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("manifest_id", name="agent_manifest_revocations_manifest_id_key"),
        sa.UniqueConstraint("org_id", "seq", name="uq_agent_manifest_revocations_seq"),
    )
    op.create_index("ix_agent_manifest_revocations_org_id", "agent_manifest_revocations", ["org_id"])
    op.create_index("ix_agent_manifest_revocations_agent_id", "agent_manifest_revocations", ["agent_id"])
    op.execute("CREATE TRIGGER agent_manifest_revocations_append_only BEFORE UPDATE OR DELETE "
               "ON agent_manifest_revocations FOR EACH ROW EXECUTE FUNCTION provenza_audit_append_only()")
    op.execute("CREATE TRIGGER agent_manifest_revocations_no_truncate BEFORE TRUNCATE "
               "ON agent_manifest_revocations FOR EACH STATEMENT EXECUTE FUNCTION provenza_audit_append_only()")


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS agent_manifest_revocations_append_only ON agent_manifest_revocations")
    op.execute("DROP TRIGGER IF EXISTS agent_manifest_revocations_no_truncate ON agent_manifest_revocations")
    op.drop_table("agent_manifest_revocations")
