# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

from sqlalchemy import DDL, CheckConstraint, Column, DateTime, ForeignKey, Integer, String, event, func
from sqlalchemy.dialects.postgresql import JSONB

from app.core.database import Base


class AgentSignature(Base):
    """
    A person's signature that brought an agent into the organization, or took
    it on (app/services/agent_signatures.py, docs/proof-of-authority.md):

      enrollment  the administrator who issued an enrollment token signed what
                  it is for - the agent's name and rights, or the agent that
                  gets a new key; the agent's key signs the same enrollment id
      owner       the agent's accountable owner signed for the agent and its key

    Append-only, like the audit log.
    """

    __tablename__ = "agent_signatures"
    __table_args__ = (
        CheckConstraint("(kind = 'enrollment' AND enrollment_id IS NOT NULL AND agent_id IS NULL) OR "
                        "(kind = 'owner' AND agent_id IS NOT NULL AND enrollment_id IS NULL)",
                        name="ck_agent_signatures_kind"),
    )

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    kind = Column(String(12), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    enrollment_id = Column(Integer, ForeignKey("agent_enrollments.id"), unique=True)
    agent_id = Column(Integer, ForeignKey("agents.id"), index=True)
    # the signed statement and its proof (signing_sessions.verify_signed), and
    # SHA-256 of the canonical statement - what the audit record names
    signed = Column(JSONB, nullable=False)
    statement_sha256 = Column(String(64), nullable=False, unique=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


def _append_only():
    from app.models.audit_log import APPEND_ONLY_FUNCTION, append_only_triggers

    table = AgentSignature.__table__
    event.listen(table, "after_create", DDL(APPEND_ONLY_FUNCTION).execute_if(dialect="postgresql"))
    for stmt in append_only_triggers(table.name):
        event.listen(table, "after_create", DDL(stmt).execute_if(dialect="postgresql"))


_append_only()
