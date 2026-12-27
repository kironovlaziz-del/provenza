# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""A kill-switch decision and its undo (services/kill_switch.py)."""

from sqlalchemy import (CheckConstraint, Column, DateTime, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, func, text)
from sqlalchemy.dialects.postgresql import JSONB

from app.core.database import Base


class KillSwitchEvent(Base):
    """One stop: an agent, a team (with its sub-teams), every agent of the
    organization, or all of its AI traffic (every agent, the gateway and
    AI requests).

    `stopped` records exactly what this decision changed, so lifting it
    gives back that and nothing more:
        agents:   [{"id", "name", "status"}]  agents it suspended, with the status they had
        chains:   [id]                        delegation chains it terminated (they stay terminated)
        team_ids: [id]                        the team and its sub-teams at the time (scope team)
    While the event is active, whatever it covers stays stopped: an agent
    created in its scope starts suspended and is added to `agents`, and an
    agent it covers cannot be switched back on by hand.
    `lift_result` says what lifting did: restored, kept (still held by
    another active stop, which now restores it) and skipped (changed since).
    `engage_proof` is the signed stop, made the same way as `lift_proof`; none
    for a stop an administrator made without a signature, one a module made,
    or one from before stops were signed.
    `lift_proof` is the administrator's signed lift (session key certified by
    their passkey, services/signing_sessions.verify_signed); none for a stop
    ended because its agent was retired, or lifted before lifts were signed."""

    __tablename__ = "kill_switch_events"
    __table_args__ = (
        CheckConstraint("scope IN ('agent', 'team', 'all_agents', 'org_traffic')", name="ck_kill_switch_scope"),
        Index("ix_kill_switch_active", "org_id", postgresql_where=text("lifted_at IS NULL")),
        Index("ix_kill_switch_receipt_due", "receipt_due_at",
              postgresql_where=text("receipt IS NULL AND receipt_due_at IS NOT NULL")),
    )

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    scope = Column(String(12), nullable=False)
    agent_id = Column(Integer, ForeignKey("agents.id", ondelete="SET NULL"))
    team_id = Column(Integer, ForeignKey("teams.id", ondelete="SET NULL"))
    target_name = Column(String(255))  # kept when the team is gone
    reason = Column(Text, nullable=False)
    stopped = Column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    created_by = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    engage_proof = Column(JSONB(none_as_null=True))
    lifted_at = Column(DateTime(timezone=True))
    lifted_by = Column(Integer, ForeignKey("users.id"))
    lift_reason = Column(Text)
    lift_result = Column(JSONB)
    lift_proof = Column(JSONB(none_as_null=True))
    # the stop receipt (services/stop_receipt.py): who stopped what, and which
    # enforcement points acknowledged it, each signed with its own key. Due
    # ACK_SECONDS after the stop (or as soon as every point answered); sealed
    # in the audit log as a "stop_receipt" record (receipt_audit_id). None for
    # a stop made before receipts.
    receipt_due_at = Column(DateTime(timezone=True))
    receipt = Column(JSONB(none_as_null=True))
    receipt_audit_id = Column(Integer)


class StopAcknowledgement(Base):
    """One enforcement point a stop was expected to reach (an egress sensor
    or an egress proxy of the organization at the time of the stop), and its
    signed acknowledgement once it answered (services/stop_receipt.py).

        expected      not answered yet
        acknowledged  answered within the stop's ACK_SECONDS
        late          answered after the receipt was made (recorded in the audit log)
        no_key        the point has no key of its own: it cannot acknowledge"""

    __tablename__ = "stop_acknowledgements"
    __table_args__ = (
        UniqueConstraint("event_id", "point", "point_id", name="uq_stop_ack_point"),
        CheckConstraint("point IN ('egress_sensor', 'egress_proxy')", name="ck_stop_ack_point"),
        CheckConstraint("status IN ('expected', 'acknowledged', 'late', 'no_key')", name="ck_stop_ack_status"),
    )

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    event_id = Column(Integer, ForeignKey("kill_switch_events.id", ondelete="CASCADE"), nullable=False, index=True)
    point = Column(String(16), nullable=False)
    point_id = Column(Integer, nullable=False)
    point_name = Column(String(255))
    status = Column(String(16), nullable=False, server_default="expected")
    # the point's key when the stop was made: an answer must be signed by it
    public_key = Column(Text)
    key_fingerprint = Column(String(60))
    statement = Column(JSONB)
    signature = Column(Text)
    received_at = Column(DateTime(timezone=True))


class StopCheck(Base):
    """"Is it still stopped?" - one check of an active stop
    (services/stop_receipt.py). Whoever checks sends a nonce of their own;
    each enforcement point the stop reached that has a key (`expected`, as
    it was when asked) answers, signed with that key, naming the nonce and
    what it holds now (`answers`, by "point:id"). The result - made when
    every point answered or CHECK_SECONDS after the question - is sealed in
    the audit log as a "stop_checked" record (result_audit_id). A point that
    does not answer is "no_answer", never "still stopped"."""

    __tablename__ = "stop_checks"
    __table_args__ = (
        UniqueConstraint("event_id", "nonce", name="uq_stop_check_nonce"),
        Index("ix_stop_checks_open", "due_at", postgresql_where=text("result IS NULL")),
    )

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    event_id = Column(Integer, ForeignKey("kill_switch_events.id", ondelete="CASCADE"), nullable=False, index=True)
    nonce = Column(String(100), nullable=False)
    requested_by = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    due_at = Column(DateTime(timezone=True), nullable=False)
    expected = Column(JSONB, nullable=False, server_default=text("'[]'::jsonb"))
    answers = Column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    result = Column(JSONB(none_as_null=True))
    result_audit_id = Column(Integer)
