"""An audit key held outside the server, and the documents key it certifies

Revision ID: a7d4e1b9c638
Revises: 9c3e5a7b2d14

An audit key can be held by a module (a KMS, an HSM): the row then names the
module and its reference to the key and has no private half. Such a key signs
only checkpoints, handovers and the certificate of a documents key, which is
held here and signs Agent Manifests, their revocations and TRACE records
(app/services/audit_signer.py).
"""

import sqlalchemy as sa
from alembic import op

revision = "a7d4e1b9c638"
down_revision = "9c3e5a7b2d14"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("audit_signing_keys", sa.Column("held_by", sa.String(31)))
    op.add_column("audit_signing_keys", sa.Column("held_ref", sa.Text()))
    op.alter_column("audit_signing_keys", "private_key_enc", existing_type=sa.Text(), nullable=True)
    op.create_check_constraint("ck_audit_signing_keys_one_holder", "audit_signing_keys",
                               "(private_key_enc IS NULL) = (held_by IS NOT NULL)")
    op.create_table(
        "audit_documents_keys",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("org_id", sa.Integer(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("audit_key_id", sa.Integer(), sa.ForeignKey("audit_signing_keys.id"), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("algorithm", sa.String(30), nullable=False),
        sa.Column("public_key", sa.Text(), nullable=False),
        sa.Column("pq_public_key", sa.Text()),
        sa.Column("private_key_enc", sa.Text(), nullable=False),
        sa.Column("pq_seed_enc", sa.Text()),
        sa.Column("fingerprint", sa.String(80), nullable=False),
        sa.Column("statement", sa.Text(), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("pq_signature", sa.Text()),
    )
    op.create_index("ix_audit_documents_keys_org_id", "audit_documents_keys", ["org_id"])


def downgrade():
    # an organization whose audit key is held outside has no key to go back to
    if op.get_bind().execute(sa.text("SELECT 1 FROM audit_signing_keys WHERE held_by IS NOT NULL LIMIT 1")).first():
        raise RuntimeError("an audit key is held outside the server: this cannot be undone")
    op.drop_table("audit_documents_keys")
    op.drop_constraint("ck_audit_signing_keys_one_holder", "audit_signing_keys")
    op.alter_column("audit_signing_keys", "private_key_enc", existing_type=sa.Text(), nullable=False)
    op.drop_column("audit_signing_keys", "held_ref")
    op.drop_column("audit_signing_keys", "held_by")
