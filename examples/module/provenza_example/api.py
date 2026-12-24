# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
  GET /api/v1/modules/example/notes/{agent_id}   the note about an agent (admin, auditor)
  PUT /api/v1/modules/example/notes/{agent_id}   write it (admin)
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import Column, ForeignKey, Integer, Text, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.core.database import Base, get_db
from app.core.errors import api_error
from app.models.agent import Agent
from app.models.user import User, UserRole
from app.services.audit_service import AuditService

router = APIRouter()


class Note(Base):
    __tablename__ = "example_notes"

    agent_id = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    text = Column(Text, nullable=False)


class NoteIn(BaseModel):
    text: str = Field(..., max_length=2000)


async def _note(db: AsyncSession, org_id: int, agent_id: int):
    # every query names the organization: Provenza does not add it for you
    if await db.scalar(select(Agent.id).where(Agent.id == agent_id, Agent.org_id == org_id)) is None:
        raise api_error(404, "agent.not_found")
    return await db.scalar(select(Note).where(Note.agent_id == agent_id, Note.org_id == org_id))


@router.get("/notes/{agent_id}")
async def read_note(agent_id: int, db: AsyncSession = Depends(get_db),
                    user: User = Depends(require_role(UserRole.admin, UserRole.auditor))):
    note = await _note(db, user.org_id, agent_id)
    return {"text": note.text if note else ""}


@router.put("/notes/{agent_id}")
async def write_note(agent_id: int, data: NoteIn, db: AsyncSession = Depends(get_db),
                     user: User = Depends(require_role(UserRole.admin))):
    note = await _note(db, user.org_id, agent_id)
    if note is None:
        db.add(Note(agent_id=agent_id, org_id=user.org_id, text=data.text))
    else:
        note.text = data.text
    await AuditService(db).log(user.org_id, user.id, "example_note", agent_id, "written", {"text": data.text})
    return {"text": data.text}
