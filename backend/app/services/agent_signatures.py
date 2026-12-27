# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Who added an agent, and who answers for it - in their own signature
(docs/proof-of-authority.md#who-added-the-agent).

An administrator issues an enrollment token; the agent then proves it holds
its key by signing that enrollment's id. The administrator signs the same
enrollment, as a task or an approval is signed: the server builds the
statement, their browser signs it with the session key their passkey
certified (app/services/signing_sessions.py).

    {"type": "provenza.agent.enrollment", "v": 1, "org_id", "user_id",
     "session_id", "enrollment_id", "purpose": "new" | "rekey", "agent_id",
     "name", "agent_type", "team_id", "role_id", "capabilities",
     "allowed_tools", "allowed_models", "max_delegation_depth",
     "require_hybrid", "expires_at", "issued_at"}

so the chain is: a person's passkey -> the enrollment -> the agent's key.

The accountable owner of an agent that is already there signs for the agent
and the key it has now - an agent added before this existed, or handed over:

    {"type": "provenza.agent.owner", "v": 1, "org_id", "user_id",
     "session_id", "agent_id", "name", "key_fingerprint", "issued_at"}

Signing is optional: an agent without a signature works, and says so. With
the organization's require_signed_enrollment on, an enrollment token works
only once it is signed, and no key is registered around it.
"""

import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from fastapi import status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import agent_signing as sig
from app.core.errors import api_error
from app.models.agent import Agent, AgentSigningKey
from app.models.agent_signature import AgentSignature
from app.models.enrollment import AgentEnrollment
from app.models.user import User
from app.services import signing_sessions
from app.services.audit_service import AuditService
from app.services.task_mandates import statement_sha256

ENROLLMENT = "provenza.agent.enrollment"
OWNER = "provenza.agent.owner"
V = 1
MAX_KEYS = 50       # how many rotations a proof follows back to the enrollment


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _session(user: User):
    return signing_sessions.require_certified(getattr(user, "_signing_session", None))


async def required(db: AsyncSession, org_id: int) -> bool:
    from app.services.agent_identity import org_settings

    return bool((await org_settings(db, org_id)).get("require_signed_enrollment"))


# ------------------------------------------------------------------ an enrollment

async def _enrollment(db: AsyncSession, user: User, enrollment_id: int, lock: bool = False) -> AgentEnrollment:
    q = select(AgentEnrollment).where(AgentEnrollment.id == enrollment_id, AgentEnrollment.org_id == user.org_id)
    e = (await db.execute(q.with_for_update() if lock else q)).scalar_one_or_none()
    if e is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "enrollment.not_found")
    if e.created_by != user.id:     # it is their word: nobody gives it for them
        raise api_error(status.HTTP_403_FORBIDDEN, "agent_signature.not_yours")
    if e.used_at or e.revoked_at or _aware(e.expires_at) <= datetime.now(timezone.utc):
        raise api_error(status.HTTP_409_CONFLICT, "agent_signature.enrollment_closed")
    if await of_enrollment(db, e.id) is not None:
        raise api_error(status.HTTP_409_CONFLICT, "agent_signature.already_signed")
    return e


def build_enrollment(user: User, session_id: str, e: AgentEnrollment) -> Dict[str, Any]:
    """The statement, without issued_at (taken from what the browser signed)."""
    return {"type": ENROLLMENT, "v": V, "org_id": user.org_id, "user_id": user.id, "session_id": session_id,
            "enrollment_id": e.id, "purpose": e.purpose, "agent_id": e.agent_id, "name": e.name,
            "agent_type": e.agent_type, "team_id": e.team_id, "role_id": e.role_id,
            "capabilities": sorted(e.capabilities or []), "allowed_tools": sorted(e.allowed_tools or []),
            "allowed_models": sorted(e.allowed_models or []), "max_delegation_depth": e.max_delegation_depth,
            "require_hybrid": bool(e.require_hybrid), "expires_at": int(_aware(e.expires_at).timestamp())}


async def enrollment_statement(db: AsyncSession, user: User, enrollment_id: int) -> Dict[str, Any]:
    s = _session(user)
    e = await _enrollment(db, user, enrollment_id)
    return dict(build_enrollment(user, s.id, e), issued_at=int(time.time()))


async def sign_enrollment(db: AsyncSession, user: User, enrollment_id: int, statement: Any,
                          signature: Any) -> AgentSignature:
    s = _session(user)
    e = await _enrollment(db, user, enrollment_id, lock=True)
    proof = await signing_sessions.verify_signed(db, s, build_enrollment(user, s.id, e), statement, signature)
    row = AgentSignature(org_id=user.org_id, kind="enrollment", user_id=user.id, enrollment_id=e.id, signed=proof,
                         statement_sha256=statement_sha256(proof["statement"]))
    db.add(row)
    await db.flush()
    await AuditService(db).log(user.org_id, user.id, "agent_enrollment", e.id, "signed", {
        "statement_sha256": row.statement_sha256, "passkey_fingerprint": passkey_fingerprint(row)})   # commits
    return row


async def of_enrollment(db: AsyncSession, enrollment_id: int) -> Optional[AgentSignature]:
    return (await db.execute(select(AgentSignature).where(
        AgentSignature.enrollment_id == enrollment_id))).scalar_one_or_none()


async def signed_enrollments(db: AsyncSession, org_id: int) -> Dict[int, AgentSignature]:
    return {r.enrollment_id: r for r in (await db.execute(select(AgentSignature).where(
        AgentSignature.org_id == org_id, AgentSignature.kind == "enrollment"))).scalars()}


# ------------------------------------------------------------------ an owner

async def _owned(db: AsyncSession, user: User, agent_id: int, lock: bool = False) -> Agent:
    q = select(Agent).where(Agent.id == agent_id, Agent.org_id == user.org_id)
    agent = (await db.execute(q.with_for_update() if lock else q)).scalar_one_or_none()
    if agent is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "agent.not_found")
    if agent.owner_user_id != user.id:
        raise api_error(status.HTTP_403_FORBIDDEN, "agent_signature.not_owner")
    if agent.status == "retired":
        raise api_error(status.HTTP_409_CONFLICT, "agent.retired")
    if not agent.public_key:
        raise api_error(status.HTTP_409_CONFLICT, "agent_signature.no_key")
    return agent


def build_owner(user: User, session_id: str, agent: Agent) -> Dict[str, Any]:
    """The statement, without issued_at (taken from what the browser signed)."""
    return {"type": OWNER, "v": V, "org_id": user.org_id, "user_id": user.id, "session_id": session_id,
            "agent_id": agent.id, "name": agent.name,
            "key_fingerprint": sig.key_fingerprint(agent.public_key, agent.pq_public_key)}


async def owner_statement(db: AsyncSession, user: User, agent_id: int) -> Dict[str, Any]:
    s = _session(user)
    return dict(build_owner(user, s.id, await _owned(db, user, agent_id)), issued_at=int(time.time()))


async def sign_owner(db: AsyncSession, user: User, agent_id: int, statement: Any, signature: Any) -> AgentSignature:
    s = _session(user)
    agent = await _owned(db, user, agent_id, lock=True)
    proof = await signing_sessions.verify_signed(db, s, build_owner(user, s.id, agent), statement, signature)
    sha = statement_sha256(proof["statement"])
    if (await db.execute(select(AgentSignature.id).where(AgentSignature.statement_sha256 == sha))).first():
        raise api_error(status.HTTP_409_CONFLICT, "agent_signature.already_signed")
    row = AgentSignature(org_id=user.org_id, kind="owner", user_id=user.id, agent_id=agent.id, signed=proof,
                         statement_sha256=sha, created_at=datetime.now(timezone.utc))
    db.add(row)
    await db.flush()
    await AuditService(db).log(user.org_id, user.id, "agent", agent.id, "owner_signed", {
        "statement_sha256": sha, "key_fingerprint": proof["statement"]["key_fingerprint"],
        "passkey_fingerprint": passkey_fingerprint(row)})   # commits
    return row


# ------------------------------------------------------------------ what is said of it

def passkey_fingerprint(row: AgentSignature) -> str:
    """As My profile -> Passkeys shows it, and tools/provenza_audit.py prints it."""
    import base64
    import hashlib

    raw = base64.b64decode(row.signed["passkey"]["public_key"])
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def out(row: Optional[AgentSignature]) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return {"user_id": row.user_id, "signed_at": datetime.fromtimestamp(row.signed["statement"]["issued_at"],
                                                                        timezone.utc),
            "passkey_fingerprint": passkey_fingerprint(row), "statement_sha256": row.statement_sha256}


async def _joined(db: AsyncSession, org_id: int, agent_ids: Iterable[int]) -> Dict[int, AgentEnrollment]:
    """agent -> the enrollment it joined with."""
    return {e.agent_id: e for e in (await db.execute(select(AgentEnrollment).where(
        AgentEnrollment.org_id == org_id, AgentEnrollment.purpose == "new", AgentEnrollment.used_at.isnot(None),
        AgentEnrollment.agent_id.in_(list(agent_ids))))).scalars()}


async def overview(db: AsyncSession, org_id: int, agents: List[Agent]) -> Dict[int, Dict[str, Any]]:
    """agent -> who added it and who answers for it now, each with the
    signature behind it, or None."""
    ids = [a.id for a in agents]
    if not ids:
        return {}
    joined = await _joined(db, org_id, ids)
    signed = await signed_enrollments(db, org_id)
    owners: Dict[int, List[AgentSignature]] = {}
    for r in (await db.execute(select(AgentSignature).where(
            AgentSignature.org_id == org_id, AgentSignature.agent_id.in_(ids)).order_by(AgentSignature.id))).scalars():
        owners.setdefault(r.agent_id, []).append(r)
    # registered directly: its first key names the administrator
    first: Dict[int, Optional[int]] = {}
    for agent_id, by in (await db.execute(select(AgentSigningKey.agent_id, AgentSigningKey.created_by).where(
            AgentSigningKey.org_id == org_id, AgentSigningKey.agent_id.in_(ids)).order_by(AgentSigningKey.id))):
        first.setdefault(agent_id, by)
    people = {u.id: u for u in (await db.execute(select(User).where(User.org_id == org_id))).scalars()}

    def person(user_id: Optional[int]) -> Dict[str, Any]:
        u = people.get(user_id) if user_id else None
        return {"user_id": user_id, "name": (u.name or u.email) if u else None, "email": u.email if u else None}

    result = {}
    for a in agents:
        e = joined.get(a.id)
        by_enrollment = signed.get(e.id) if e else None
        since = _aware(a.owner_changed_at) if a.owner_changed_at else None
        mine = [r for r in owners.get(a.id, []) if r.user_id == a.owner_user_id
                and (since is None or _aware(r.created_at) >= since)]
        # whoever added the agent and still owns it has signed for it already
        own = mine[-1] if mine else by_enrollment if (
            since is None and by_enrollment is not None and by_enrollment.user_id == a.owner_user_id) else None
        result[a.id] = {
            "added": {**person(e.created_by if e else first.get(a.id)), "at": a.created_at,
                      "how": "enrollment" if e else "direct", "signature": out(by_enrollment)},
            "owner": {**person(a.owner_user_id), "since": since, "signature": out(own)},
        }
    return result


# ------------------------------------------------------------------ Proof of Authority

def _key_proof(k: AgentSigningKey) -> Dict[str, Any]:
    p = k.proof or {}
    out = {"kind": p["kind"], "statement": json.loads(p["statement"]), "signature": p["signature"],
           "pq_signature": p.get("pq_signature")}
    if p["kind"] == "rotation":
        out.update(old_signature=p["old_signature"], old_pq_signature=p.get("old_pq_signature"))
    return out


async def _owner_at(db: AsyncSession, org_id: int, agent_id: int, at: datetime) -> Optional[AgentSignature]:
    """The signature of whoever owned the agent then - not of an owner before them."""
    from app.models.audit_log import AIAuditLog

    # recorded_at is in whole seconds
    until = at + timedelta(seconds=1)
    since = await db.scalar(select(AIAuditLog.created_at).where(
        AIAuditLog.org_id == org_id, AIAuditLog.entity_type == "agent", AIAuditLog.entity_id == agent_id,
        AIAuditLog.action == "owner_changed", AIAuditLog.created_at <= until)
        .order_by(AIAuditLog.id.desc()).limit(1))
    q = select(AgentSignature).where(AgentSignature.org_id == org_id, AgentSignature.agent_id == agent_id,
                                     AgentSignature.created_at <= until)
    if since is not None:
        q = q.where(AgentSignature.created_at >= _aware(since))
    return (await db.execute(q.order_by(AgentSignature.id.desc()).limit(1))).scalar_one_or_none()


async def proof(db: AsyncSession, org_id: int, agent_id: int, public_key: str, at: Optional[datetime],
                ) -> Optional[Dict[str, Any]]:
    """Who let in the agent whose key this is, for Proof of Authority:

      keys        how the key came about, oldest first: the enrollment the
                  agent signed, then every rotation up to this key
      enrollment  the person's signature on that enrollment
      owner       the signature of its owner at the time, on one of these keys

    None when nobody signed for it."""
    keys = list((await db.execute(select(AgentSigningKey).where(
        AgentSigningKey.org_id == org_id, AgentSigningKey.agent_id == agent_id))).scalars())
    by_fp = {k.fingerprint: k for k in keys}
    k = next((x for x in keys if x.public_key == public_key), None)
    if k is None:
        return None
    path, seen = [], {k.fingerprint}     # no key is ever registered twice (check_new_key)
    while k is not None and (k.proof or {}).get("kind") and len(path) < MAX_KEYS:
        path.append(k)
        seen.add(k.fingerprint)
        if k.proof["kind"] != "rotation":
            break
        k = by_fp.get(json.loads(k.proof["statement"])["old_key_fingerprint"])
    path.reverse()
    enrollment = None
    if path and path[0].proof["kind"] != "rotation":
        enrollment = await of_enrollment(db, path[0].proof["enrollment_id"])
    owner = await _owner_at(db, org_id, agent_id, _aware(at) if at else datetime.now(timezone.utc))
    if owner is not None and owner.signed["statement"]["key_fingerprint"] not in seen:
        owner = None
    if enrollment is None and owner is None:
        return None
    return {"keys": [_key_proof(x) for x in path] if enrollment is not None else [],
            "enrollment": enrollment.signed if enrollment is not None else None,
            "owner": owner.signed if owner is not None else None}
