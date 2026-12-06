# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Which Agent Manifests a transaction must revoke, noted as it happens.

An agent that stops being active - a kill switch, a quarantine, a suspension
by hand or by offboarding, retirement - must not keep a manifest that still
verifies. Rather than relying on every place that changes an agent's status
to remember it, a flush of the session notes each agent whose status left
"active"; the revocations are then signed and appended to the audit log by
AuditService.log, in the same transaction, just before that transaction's
own record (app/services/manifest_revocation.py). A caller that commits
first and writes its audit record right after gets the revocation in that
record's transaction; if no audit record follows at all, the sweep revokes
those manifests within a minute.
"""

from typing import Any, Dict, Iterable, Optional

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

PENDING = "provenza.manifest_revocations"   # session.info: {key: {"org_id", "agent_id" | "manifest_id", ...}}
CAUSE = "provenza.manifest_revocation_cause"  # session.info: {agent_id: reason code}


def _pending(info: Dict[str, Any]) -> Dict[Any, Dict[str, Any]]:
    return info.setdefault(PENDING, {})


def note_agent(info: Dict[str, Any], org_id: int, agent_id: int) -> None:
    _pending(info)[("agent", agent_id)] = {"org_id": org_id, "agent_id": agent_id}


def note_manifest(info: Dict[str, Any], org_id: int, manifest_id: str, reason: str) -> None:
    _pending(info)[("manifest", manifest_id)] = {"org_id": org_id, "manifest_id": manifest_id, "reason": reason}


def note_cause(info: Dict[str, Any], agent_ids: Iterable[int], reason: str) -> None:
    """Why these agents stopped, when the status alone does not say (a kill
    switch suspends: POLICY_VIOLATION rather than OTHER)."""
    causes = info.setdefault(CAUSE, {})
    for i in agent_ids:
        causes[i] = reason


def cause_of(info: Dict[str, Any], agent_id: int) -> Optional[str]:
    return (info.get(CAUSE) or {}).get(agent_id)


def forget_causes(info: Dict[str, Any], agent_ids: Iterable[int]) -> None:
    causes = info.get(CAUSE) or {}
    for i in agent_ids:
        causes.pop(i, None)


def take(info: Dict[str, Any], org_id: int) -> list:
    """The notes of one organization, removed from the session."""
    pend = info.get(PENDING) or {}
    keys = [k for k, v in pend.items() if v["org_id"] == org_id]
    return [pend.pop(k) for k in keys]


def _before_flush(session, flush_context, instances):
    from app.models.agent import Agent

    for obj in session.dirty:
        if not isinstance(obj, Agent):
            continue
        hist = inspect(obj).attrs.status.history
        if hist.deleted and "active" in hist.deleted and obj.status != "active" and obj.id is not None:
            note_agent(session.info, obj.org_id, obj.id)


def _after_rollback(session, previous_transaction=None):
    if getattr(previous_transaction, "nested", False):
        return  # a savepoint: the notes are checked against the agent's status when applied
    session.info.pop(PENDING, None)
    session.info.pop(CAUSE, None)


def install() -> None:
    for name, fn in (("before_flush", _before_flush), ("after_soft_rollback", _after_rollback)):
        if not event.contains(Session, name, fn):
            event.listen(Session, name, fn)


install()
