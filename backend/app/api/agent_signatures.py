# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Who added an agent, and who answers for it, signed with their passkey
(app/services/agent_signatures.py):

    POST /agent-enrollment/tokens/{id}/statement   what the administrator's session key signs
    POST /agent-enrollment/tokens/{id}/sign        the signed statement
    GET  /agents/{id}/accountability               who added it, who owns it, and their signatures
    POST /agents/{id}/owner/statement              what the owner's session key signs
    POST /agents/{id}/owner/sign                   the signed statement
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_role
from app.core.database import get_db
from app.models.user import User, UserRole
from app.services import agent_signatures
from app.services.agent_registry import AgentRegistry

enrollments = APIRouter()
agents = APIRouter()
_admin = require_role(UserRole.admin)


class SignedIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # the statement from POST .../statement with the session key's signature
    statement: dict
    signature: str = Field(max_length=200)


@enrollments.post("/tokens/{enrollment_id}/statement")
async def enrollment_statement(enrollment_id: int, db: AsyncSession = Depends(get_db), user: User = Depends(_admin)):
    """What the administrator who issued the token signs to answer for it."""
    return {"statement": await agent_signatures.enrollment_statement(db, user, enrollment_id)}


@enrollments.post("/tokens/{enrollment_id}/sign")
async def sign_enrollment(enrollment_id: int, data: SignedIn, db: AsyncSession = Depends(get_db),
                          user: User = Depends(_admin)):
    row = await agent_signatures.sign_enrollment(db, user, enrollment_id, data.statement, data.signature)
    return agent_signatures.out(row)


@agents.get("/{agent_id}/accountability")
async def accountability(agent_id: int, db: AsyncSession = Depends(get_db), user: User = Depends(get_current_user)):
    agent = await AgentRegistry(db).get_agent(agent_id, user.org_id)
    return (await agent_signatures.overview(db, user.org_id, [agent]))[agent.id]


@agents.post("/{agent_id}/owner/statement")
async def owner_statement(agent_id: int, db: AsyncSession = Depends(get_db), user: User = Depends(_admin)):
    """What the agent's owner signs to answer for the agent and its key."""
    return {"statement": await agent_signatures.owner_statement(db, user, agent_id)}


@agents.post("/{agent_id}/owner/sign")
async def sign_owner(agent_id: int, data: SignedIn, db: AsyncSession = Depends(get_db), user: User = Depends(_admin)):
    return agent_signatures.out(await agent_signatures.sign_owner(db, user, agent_id, data.statement, data.signature))
