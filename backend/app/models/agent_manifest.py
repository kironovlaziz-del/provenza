# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

from sqlalchemy import Column, DateTime, ForeignKey, Integer, LargeBinary, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB

from app.core.database import Base


class AgentManifestRecord(Base):
    """An Agent Manifest (AgenTrust Agent Manifest v0.2) Provenza issued for an
    agent: the signed COSE envelope as it was handed out, and its payload for
    display. A new one is issued when what it binds changes; it names the one
    before it (previous_manifest_id). See app/services/agent_manifest.py."""

    __tablename__ = "agent_manifests"

    id = Column(Integer, primary_key=True)
    manifest_id = Column(String(36), nullable=False, unique=True)   # UUID v7
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    agent_id = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False, index=True)
    previous_manifest_id = Column(String(36))
    content_hash = Column(String(64), nullable=False)   # what it binds, without times and ids
    payload = Column(JSONB, nullable=False)             # the signed manifest document
    envelope = Column(LargeBinary, nullable=False)      # COSE_Sign / COSE_Sign1 bytes
    key_fingerprint = Column(String(80), nullable=False)
    issued_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    issued_by = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class AgentManifestRevocation(Base):
    """An Agent Manifest withdrawn before it expired (AgenTrust spec v0.2
    section 3.7): the agent was stopped, quarantined, suspended or retired, or
    a new manifest replaced it. Final - there is no un-revoke: append-only
    like the audit log, and written in the same transaction as its audit record
    (entity "agent_manifest_revocation", entity_id = id), which carries the signed revocation
    record and links it to the one before it (seq, prev_record_sha256), so the
    list can be proven complete offline. See app/services/manifest_revocation.py."""

    __tablename__ = "agent_manifest_revocations"
    __table_args__ = (UniqueConstraint("org_id", "seq", name="uq_agent_manifest_revocations_seq"),)

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    agent_id = Column(Integer, ForeignKey("agents.id"), nullable=False, index=True)
    manifest_id = Column(String(36), nullable=False, unique=True)   # one revocation per manifest
    seq = Column(Integer, nullable=False)                           # 1, 2, ... within the organization
    reason = Column(String(32), nullable=False)                     # the section 3.7 reason code
    revoked_at = Column(DateTime(timezone=True), nullable=False)
    revoked_by = Column(String(300), nullable=False)                # the issuer's SPIFFE ID
    record_sha256 = Column(String(64), nullable=False)              # RFC 8785 form of the signed fields
    prev_record_sha256 = Column(String(64))                         # the one before it; None for the first
    key_fingerprint = Column(String(80), nullable=False)            # the audit key that signed it
    signature = Column(String(100), nullable=False)                 # Ed25519, base64url, as the SDK reads it
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


def _revocations_append_only():
    from sqlalchemy import DDL, event

    from app.models.audit_log import APPEND_ONLY_FUNCTION, append_only_triggers

    table = AgentManifestRevocation.__table__
    event.listen(table, "after_create", DDL(APPEND_ONLY_FUNCTION).execute_if(dialect="postgresql"))
    for stmt in append_only_triggers(table.name):
        event.listen(table, "after_create", DDL(stmt).execute_if(dialect="postgresql"))


_revocations_append_only()
