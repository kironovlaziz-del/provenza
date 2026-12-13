"""Delegation chains bound to their first hop

Revision ID: b7d2f4a6c8e0
Revises: 25085e8fd6f6

A chain's first hop is signed before the chain has an id. The chain now
keeps the SHA-256 of that hop's canonical payload (root_sha256), and the
statement its root agent signs right after, naming the chain id and that
hash (chain.bind, app/pvp/chain_bind.py). Chains that already exist get
root_sha256 from their first signed hop; they have no bind statement.
"""

import hashlib
import json

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "b7d2f4a6c8e0"
down_revision = "25085e8fd6f6"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("delegation_chains", sa.Column("root_sha256", sa.String(64)))
    op.add_column("delegation_chains", sa.Column("bind_statement", JSONB))
    op.add_column("delegation_chains", sa.Column("bind_signature", sa.Text()))
    op.add_column("delegation_chains", sa.Column("bind_pq_signature", sa.Text()))
    op.add_column("delegation_chains", sa.Column("bind_public_key", sa.Text()))
    op.add_column("delegation_chains", sa.Column("bind_pq_public_key", sa.Text()))
    op.add_column("delegation_chains", sa.Column("bound_at", sa.DateTime(timezone=True)))

    # the first hop of each chain (the lowest id), where it was signed
    conn = op.get_bind()
    rows = conn.execute(sa.text(
        "SELECT DISTINCT ON (chain_id) chain_id, signed_payload FROM delegation_hops "
        "ORDER BY chain_id, id")).fetchall()
    for chain_id, payload in rows:
        if not isinstance(payload, dict) or payload.get("chain_id") is not None:
            continue
        # the canonical form agents sign (app/core/agent_signing.py, canonical_bytes)
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"))
                                .encode("utf-8")).hexdigest()
        conn.execute(sa.text("UPDATE delegation_chains SET root_sha256 = :d WHERE id = :i"),
                     {"d": digest, "i": chain_id})


def downgrade():
    for col in ("bound_at", "bind_pq_public_key", "bind_public_key", "bind_pq_signature", "bind_signature",
                "bind_statement", "root_sha256"):
        op.drop_column("delegation_chains", col)
