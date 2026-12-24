from sqlalchemy import (DDL, BigInteger, Boolean, CheckConstraint, Column, DateTime, ForeignKey, Index, Integer,
                        String, Text, UniqueConstraint, event, text)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.sql import func

from app.core.database import Base


class AIAuditLog(Base):
    """One audit record. Append-only: a database trigger refuses UPDATE and
    DELETE (docs/audit-proofs.md), and every record is chained to the one
    before it in its organization (seq, prev_hash, record_hash -
    app/core/audit_chain.py). Written only through AuditService.log."""

    __tablename__ = "ai_audit_logs"
    __table_args__ = (UniqueConstraint("org_id", "seq", name="uq_ai_audit_logs_org_seq"),)

    id = Column(Integer, primary_key=True, index=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False)
    actor_user_id = Column(Integer, ForeignKey("users.id"))
    entity_type = Column(String(50), nullable=False)
    entity_id = Column(Integer)
    action = Column(String(50), nullable=False)
    metadata_json = Column(JSONB)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    seq = Column(BigInteger, nullable=False)
    prev_hash = Column(String(64), nullable=False)
    record_hash = Column(String(64), nullable=False)


class AuditSigningKey(Base):
    """An audit key: signs checkpoints. Ed25519 always, ML-DSA-65 when the
    server's `cryptography` supports it. Private halves are stored encrypted
    with the server ENCRYPTION_KEY (scripts/rotate_encryption_key.py covers
    them). Each organization gets its own key (org_id); keys created before
    per-organization keys existed have org_id NULL and stay in use by the
    organizations whose checkpoints they signed until those rotate.
    Which key signs for an organization: audit_proofs.current_key().
    A key can instead be held outside the server, by a module (held_by) that
    knows it as held_ref: then there is no private half here."""

    __tablename__ = "audit_signing_keys"
    __table_args__ = (
        CheckConstraint("(private_key_enc IS NULL) = (held_by IS NOT NULL)", name="ck_audit_signing_keys_one_holder"),
    )

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    algorithm = Column(String(30), nullable=False)
    public_key = Column(Text, nullable=False)
    pq_public_key = Column(Text)
    private_key_enc = Column(Text)
    pq_seed_enc = Column(Text)
    held_by = Column(String(31))
    held_ref = Column(Text)
    fingerprint = Column(String(80), nullable=False)
    active = Column(Boolean, nullable=False, server_default="true")  # unused since per-organization keys


class AuditDocumentsKey(Base):
    """The key that signs an organization's Agent Manifests, their revocations
    and TRACE records while its audit key is held outside the server: a stop
    revokes manifests at once, whether or not the outside key answers, and
    what it signs has no size limit. Held here, one per outside audit key,
    certified by it: `statement` names this key's fingerprint and carries the
    audit key's signatures (audit_chain.documents_key_statement)."""

    __tablename__ = "audit_documents_keys"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    audit_key_id = Column(Integer, ForeignKey("audit_signing_keys.id"), nullable=False, unique=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    algorithm = Column(String(30), nullable=False)
    public_key = Column(Text, nullable=False)
    pq_public_key = Column(Text)
    private_key_enc = Column(Text, nullable=False)
    pq_seed_enc = Column(Text)
    fingerprint = Column(String(80), nullable=False)
    statement = Column(Text, nullable=False)
    signature = Column(Text, nullable=False)
    pq_signature = Column(Text)


class AuditKeyRotation(Base):
    """A proposed change of an organization's audit key. Takes effect only
    after a quorum of admins approved it - each typing the new key's
    fingerprint as published outside Provenza - and a notice period passed.
    At most one pending rotation per organization."""

    __tablename__ = "audit_key_rotations"
    __table_args__ = (
        Index("uq_audit_key_rotations_pending", "org_id", unique=True, postgresql_where=text("status = 'pending'")),
    )

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    old_key_id = Column(Integer, ForeignKey("audit_signing_keys.id"), nullable=False)
    new_key_id = Column(Integer, ForeignKey("audit_signing_keys.id"), nullable=False)
    proposed_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    proposed_at = Column(DateTime(timezone=True), nullable=False)
    activate_after = Column(DateTime(timezone=True), nullable=False)
    quorum = Column(Integer, nullable=False)
    # the organization's active admins when it was proposed: only they can
    # approve, so promoting or creating an admin afterwards cannot make a quorum
    eligible_admins = Column(JSONB, nullable=False)
    reason = Column(String(500))
    status = Column(String(20), nullable=False, server_default="pending")  # pending / completed / cancelled
    decided_by = Column(Integer, ForeignKey("users.id"))
    decided_at = Column(DateTime(timezone=True))


class AuditKeyRotationApproval(Base):
    __tablename__ = "audit_key_rotation_approvals"
    __table_args__ = (UniqueConstraint("rotation_id", "user_id", name="uq_audit_key_rotation_approvals_user"),)

    id = Column(Integer, primary_key=True)
    rotation_id = Column(Integer, ForeignKey("audit_key_rotations.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    approved_at = Column(DateTime(timezone=True), nullable=False)


class AuditKeyHandover(Base):
    """The old key's signed consent to the new one, countersigned by the new
    key (proof it exists). Append-only. Verifiers still require the new
    fingerprint from an independent source - this links it to the old one."""

    __tablename__ = "audit_key_handovers"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    rotation_id = Column(Integer, ForeignKey("audit_key_rotations.id"), nullable=False, unique=True)
    tree_size = Column(BigInteger, nullable=False)
    root_hash = Column(String(64), nullable=False)
    issued_at = Column(DateTime(timezone=True), nullable=False)
    statement = Column(Text, nullable=False)
    old_key_id = Column(Integer, ForeignKey("audit_signing_keys.id"), nullable=False)
    new_key_id = Column(Integer, ForeignKey("audit_signing_keys.id"), nullable=False)
    old_fingerprint = Column(String(80), nullable=False)
    new_fingerprint = Column(String(80), nullable=False)
    old_public_key = Column(Text, nullable=False)
    old_pq_public_key = Column(Text)
    new_public_key = Column(Text, nullable=False)
    new_pq_public_key = Column(Text)
    old_signature = Column(Text, nullable=False)
    old_pq_signature = Column(Text)
    new_signature = Column(Text, nullable=False)
    new_pq_signature = Column(Text)


class AuditCheckpoint(Base):
    """A signed Merkle root over the first tree_size records of one
    organization's audit log. Append-only, like the log."""

    __tablename__ = "audit_checkpoints"
    __table_args__ = (UniqueConstraint("org_id", "tree_size", name="uq_audit_checkpoints_org_size"),)

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    tree_size = Column(BigInteger, nullable=False)
    root_hash = Column(String(64), nullable=False)
    issued_at = Column(DateTime(timezone=True), nullable=False)
    statement = Column(Text, nullable=False)  # the exact canonical text that was signed
    algorithm = Column(String(30), nullable=False)
    signature = Column(Text, nullable=False)
    pq_signature = Column(Text)
    key_id = Column(Integer, ForeignKey("audit_signing_keys.id"), nullable=False)
    public_key = Column(Text, nullable=False)
    pq_public_key = Column(Text)
    key_fingerprint = Column(String(80), nullable=False)


class AuditTsaSettings(Base):
    """An organization's Time-Stamp Authority (RFC 3161, app/services/audit_witness.py):
    every checkpoint's statement is time-stamped there. trust_pem is what the
    TSA's answers must chain to (its certificate or its CA)."""

    __tablename__ = "audit_tsa_settings"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, unique=True)
    enabled = Column(Boolean, nullable=False, server_default="false")
    url = Column(String(500), nullable=False)
    trust_pem = Column(Text, nullable=False)
    last_error = Column(String(500))
    last_error_at = Column(DateTime(timezone=True))
    updated_by = Column(Integer, ForeignKey("users.id"))
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class AuditCheckpointTimestamp(Base):
    """An RFC 3161 time-stamp token over a checkpoint's statement (SHA-256 of
    its canonical text): proof, signed by a third party, that the checkpoint
    existed at gen_time. Append-only, like the checkpoints."""

    __tablename__ = "audit_checkpoint_timestamps"
    __table_args__ = (UniqueConstraint("checkpoint_id", "tsa_url", name="uq_audit_checkpoint_tsa"),)

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    checkpoint_id = Column(Integer, ForeignKey("audit_checkpoints.id"), nullable=False, index=True)
    tsa_url = Column(String(500), nullable=False)
    token = Column(Text, nullable=False)              # the TimeStampToken, DER, base64
    gen_time = Column(DateTime(timezone=True), nullable=False)
    serial = Column(String(64), nullable=False)
    tsa_subject = Column(String(500), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AuditPublicationSettings(Base):
    """Where an organization's checkpoints are published outside the server
    (app/services/audit_publish.py), and how often. No row: the defaults -
    Sigstore Rekor every hour. Each target is outbound traffic to the host it
    names and can be switched off. The publishing key (ECDSA P-256) signs
    only what is sent to Rekor, which does not take the audit key's
    Ed25519 + ML-DSA signatures; it is made with the first publication and
    never replaced through the API."""

    __tablename__ = "audit_publication_settings"

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, unique=True)
    interval_minutes = Column(Integer, nullable=False, server_default="60")
    # Sigstore Rekor (a public transparency log)
    rekor_enabled = Column(Boolean, nullable=False, server_default="true")
    rekor_url = Column(String(500), nullable=False, server_default="https://rekor.sigstore.dev")
    rekor_public_key = Column(Text)              # PEM; required for an instance other than the public one
    rekor_last_error = Column(String(500))
    rekor_last_error_at = Column(DateTime(timezone=True))
    # an S3 (or S3-compatible) bucket with Object Lock
    s3_enabled = Column(Boolean, nullable=False, server_default="false")
    s3_endpoint = Column(String(500))
    s3_region = Column(String(50))
    s3_bucket = Column(String(100))
    s3_prefix = Column(String(200))
    s3_access_key = Column(String(200))
    s3_secret_enc = Column(Text)
    s3_retention_days = Column(Integer)
    s3_last_error = Column(String(500))
    s3_last_error_at = Column(DateTime(timezone=True))
    # the publishing key
    publish_private_key_enc = Column(Text)
    publish_public_key = Column(Text)            # PEM (SubjectPublicKeyInfo)
    publish_key_fingerprint = Column(String(80))
    updated_by = Column(Integer, ForeignKey("users.id"))
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class AuditCheckpointPublication(Base):
    """A checkpoint published outside the server: the target, where, and the
    receipt (for Rekor the log entry with its signed entry timestamp, verified
    before it is kept). Append-only, like the checkpoints."""

    __tablename__ = "audit_checkpoint_publications"
    __table_args__ = (UniqueConstraint("checkpoint_id", "target", "destination", name="uq_audit_publication"),)

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    checkpoint_id = Column(Integer, ForeignKey("audit_checkpoints.id"), nullable=False, index=True)
    target = Column(String(20), nullable=False)          # rekor | s3
    destination = Column(String(500), nullable=False)    # the log URL, or endpoint/bucket
    reference = Column(String(200), nullable=False)      # Rekor entry UUID, or the object's version
    location = Column(String(500))                       # where to see it: a URL or the object key
    log_index = Column(BigInteger)                       # Rekor
    published_at = Column(DateTime(timezone=True), nullable=False)   # Rekor's integrated time, else ours
    receipt = Column(Text, nullable=False)               # JSON
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


# --- append-only enforcement ------------------------------------------------
# No percent signs in this SQL: DDL() and DBAPI drivers treat them as
# format markers. Same SQL as migration d5e8a1c3f7b2; attached here too so test databases
# built with metadata.create_all get it. Only DELETE / TRUNCATE can be let
# through, and only in a transaction that set provenza.allow_purge = 'on'
# (scripts/delete_org.py). UPDATE is never allowed.
APPEND_ONLY_FUNCTION = """
CREATE OR REPLACE FUNCTION provenza_audit_append_only() RETURNS trigger AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE')
       AND coalesce(current_setting('provenza.allow_purge', true), '') = 'on' THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        END IF;
        RETURN NULL;
    END IF;
    RAISE EXCEPTION USING
        MESSAGE = 'provenza: ' || TG_TABLE_NAME || ' is append-only (' || TG_OP || ' refused)',
        ERRCODE = 'insufficient_privilege';
END
$$ LANGUAGE plpgsql
"""

APPEND_ONLY_TABLES = ("ai_audit_logs", "audit_checkpoints", "audit_key_handovers", "audit_checkpoint_timestamps",
                      "audit_checkpoint_publications")


def append_only_triggers(table: str):
    return (
        f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} "
        f"FOR EACH ROW EXECUTE FUNCTION provenza_audit_append_only()",
        f"CREATE TRIGGER {table}_no_truncate BEFORE TRUNCATE ON {table} "
        f"FOR EACH STATEMENT EXECUTE FUNCTION provenza_audit_append_only()",
    )


for _table in (AIAuditLog.__table__, AuditCheckpoint.__table__, AuditKeyHandover.__table__,
               AuditCheckpointTimestamp.__table__, AuditCheckpointPublication.__table__):
    event.listen(_table, "after_create", DDL(APPEND_ONLY_FUNCTION).execute_if(dialect="postgresql"))
    for _stmt in append_only_triggers(_table.name):
        event.listen(_table, "after_create", DDL(_stmt).execute_if(dialect="postgresql"))
