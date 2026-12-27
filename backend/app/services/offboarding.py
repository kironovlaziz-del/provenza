# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Offboarding: a person leaves, and so does everything acting in their name.

Called when a user is deactivated - by an admin (Settings -> Users) or by the
identity provider through SCIM (app/api/scim.py):

  the user      disabled; every session ends (sessions_valid_after)
  their agents  every agent they own (owner_user_id): its API key revoked at
                once - the key stops authenticating everywhere, the egress
                proxy and permits included - and the agent suspended
  enrollments   the enrollment tokens they issued and nobody used: closed

Reactivating the user does not bring the agents back: an admin decides,
agent by agent (a new key, then reactivate). Each step is audited.

An agent never acts for nobody. An agent whose owner is not an active person
of its organization any more - however that came about: disabled before
offboarding existed, changed by hand, no owner at all - is disarmed the same
way: the first time it calls (require_owner), and by the hourly sweep
(sweep_ownerless) if it does not call. It is never given another person's
authority in the meantime, and an admin gives it a new owner (change_owner),
then a new key, then reactivates it.
"""

import secrets
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import status
from sqlalchemy import and_, exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import api_error
from app.core.security import hash_api_key
from app.models.agent import Agent
from app.models.agent_action import AgentIncident
from app.models.enrollment import AgentEnrollment
from app.models.user import User
from app.services.audit_service import AuditService


OWNERLESS_INCIDENT = "agent_owner_inactive"


def _disarm(agent: Agent, now: datetime) -> bool:
    """Revoke the agent's key and suspend it if active. True if anything changed."""
    changed = False
    if agent.api_key_revoked_at is None:
        # api_key_hash is NOT NULL + unique: the hash of a secret nobody holds
        agent.api_key_hash = hash_api_key(secrets.token_urlsafe(48))
        agent.previous_api_key_hash = None
        agent.previous_key_expires_at = None
        agent.api_key_revoked_at = now
        changed = True
    if agent.status == "active":
        agent.status = "suspended"
        changed = True
    return changed


async def offboard(db: AsyncSession, user: User, *, actor_id: Optional[int], via: str) -> Dict[str, Any]:
    """Deactivate `user` and disarm what acts for them. `via`: "admin" | "scim".
    Commits."""
    now = datetime.now(timezone.utc)
    org_id, user_id = user.org_id, user.id
    before = user.status
    user.status = "disabled"
    user.sessions_valid_after = now

    agents = (await db.execute(select(Agent).where(
        Agent.org_id == org_id, Agent.owner_user_id == user_id, Agent.status != "retired"))).scalars().all()
    disarmed: List[int] = []
    for a in agents:
        _disarm(a, now)
        disarmed.append(a.id)

    open_tokens = (await db.execute(select(AgentEnrollment).where(
        AgentEnrollment.org_id == org_id, AgentEnrollment.created_by == user_id,
        AgentEnrollment.used_at.is_(None), AgentEnrollment.revoked_at.is_(None)))).scalars().all()
    for e in open_tokens:
        e.revoked_at, e.challenge = now, None
    closed = [e.id for e in open_tokens]
    await db.commit()

    audit = AuditService(db)
    await audit.log(org_id, actor_id, "user", user_id, "offboarded",
                    {"via": via, "from": before, "agents_suspended": disarmed, "enrollments_closed": closed})
    for agent_id in disarmed:
        await audit.log(org_id, actor_id, "agent", agent_id, "suspended_with_owner",
                        {"owner_user_id": user_id, "via": via, "api_key_revoked": True})
    return {"user_id": user_id, "agents_suspended": disarmed, "enrollments_closed": closed}


# ---------------------------------------------------------------------- agents without an owner

async def owner_of(db: AsyncSession, agent: Agent) -> Optional[User]:
    """The person the agent acts for: its owner, if an active person of its
    organization. Never anyone else."""
    if agent.owner_user_id is None:
        return None
    owner = await db.get(User, agent.owner_user_id)
    if owner is None or owner.status != "active" or owner.org_id != agent.org_id:
        return None
    return owner


async def disarm_ownerless(db: AsyncSession, agent_id: int, *, via: str) -> bool:
    """The agent's owner is gone: disarm it as offboarding does, with an
    incident and an audit record. `via`: "request" | "sweep". Commits. True
    when it disarmed it now (False: it has an owner again, or was already)."""
    agent = (await db.execute(select(Agent).where(Agent.id == agent_id).with_for_update()
                              .execution_options(populate_existing=True))).scalar_one_or_none()
    if agent is None or agent.status == "retired" or await owner_of(db, agent) is not None:
        await db.commit()
        return False
    org_id = agent.org_id
    owner = await db.get(User, agent.owner_user_id) if agent.owner_user_id else None
    was = agent.status
    if not _disarm(agent, datetime.now(timezone.utc)):
        await db.commit()
        return False
    details = {"owner_user_id": agent.owner_user_id,
               "owner_status": None if owner is None else (owner.status if owner.org_id == org_id else "elsewhere"),
               "status_before": was, "via": via, "api_key_revoked": True}
    incident = AgentIncident(org_id=org_id, agent_id=agent.id, incident_type=OWNERLESS_INCIDENT, severity="high",
                             details=details)
    db.add(incident)
    await db.flush()
    await AuditService(db).log(org_id, None, "agent", agent.id, "suspended_without_owner",
                               {"incident_id": incident.id, **details})   # commits
    return True


async def require_owner(db: AsyncSession, agent: Agent) -> User:
    """The person an agent's call acts for. An agent without an active owner
    is disarmed and refused: it never borrows an administrator's authority."""
    owner = await owner_of(db, agent)
    if owner is None:
        await disarm_ownerless(db, agent.id, via="request")
        raise api_error(status.HTTP_403_FORBIDDEN, "agent.owner_inactive")
    return owner


async def check_owner(db: AsyncSession, agent: Agent) -> None:
    """Switching an agent back on is refused while it has no active owner:
    an admin gives it one first (change_owner)."""
    if await owner_of(db, agent) is None:
        raise api_error(status.HTTP_409_CONFLICT, "agent.owner_inactive")


async def sweep_ownerless(db: AsyncSession) -> List[int]:
    """Every agent not yet disarmed whose owner is not an active person of its
    organization (the hourly beat task): those that do not call are found too."""
    active_owner = exists().where(and_(User.id == Agent.owner_user_id, User.org_id == Agent.org_id,
                                       User.status == "active"))
    ids = list((await db.execute(select(Agent.id).where(
        Agent.status != "retired", or_(Agent.api_key_revoked_at.is_(None), Agent.status == "active"),
        ~active_owner).order_by(Agent.id))).scalars())
    await db.commit()
    return [i for i in ids if await disarm_ownerless(db, i, via="sweep")]


async def change_owner(db: AsyncSession, actor: User, agent_id: int, owner_user_id: int) -> Agent:
    """An admin names the person accountable for the agent: an active
    administrator of its organization, or of its team. The agent is not switched back on: a
    new key and reactivation stay separate decisions. Commits."""
    agent = (await db.execute(select(Agent).where(Agent.id == agent_id, Agent.org_id == actor.org_id)
                              .with_for_update())).scalar_one_or_none()
    if agent is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "agent.not_found")
    if agent.status == "retired":
        raise api_error(status.HTTP_409_CONFLICT, "agent.retired")
    owner = await db.get(User, owner_user_id)
    if owner is None or owner.org_id != actor.org_id:
        raise api_error(status.HTTP_404_NOT_FOUND, "user.not_found")
    from app.services import team_admins

    if owner.status != "active" or (owner.role != "admin" and agent.team_id not in await team_admins.teams_of(db, owner)):
        raise api_error(status.HTTP_422_UNPROCESSABLE_ENTITY, "agent.owner_not_active_admin")
    before = agent.owner_user_id
    if before == owner.id:
        await db.commit()
        return agent
    agent.owner_user_id, agent.owner_changed_at = owner.id, datetime.now(timezone.utc)
    await db.flush()
    await AuditService(db).log(actor.org_id, actor.id, "agent", agent.id, "owner_changed",
                               {"from": before, "to": owner.id})   # commits
    await db.refresh(agent)
    return agent
