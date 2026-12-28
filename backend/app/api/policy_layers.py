# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Hierarchical policies (services/hier_policy.py, core/policy_doc.py).

    GET  /policy-layers/overview                         which levels have rules
    GET  /policy-layers?scope=org|team|agent&target_id=  one level (empty when never written)
    PUT  /policy-layers                                  write a level (admin), YAML or document
    POST /policy-layers/preview                          a draft and the effective policy it gives
    GET  /policy-layers/effective?agent_id= | team_id=   the combined policy, with sources
    GET  /policy-layers/schema                           fields and how levels combine

by_team: the rules a team keeps for itself, beside the administrators' ones.
Who administers a team (services/team_admins.py) writes only those.
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.core import policy_doc
from app.core.database import get_db
from app.core.errors import api_error
from app.models.agent import Agent
from app.models.user import User, UserRole
from app.services import hier_policy, team_admins
from app.services.audit_service import AuditService

router = APIRouter()
_admin = require_role(UserRole.admin)
# reading shows the rules: not for every user
_reviewer = require_role(UserRole.admin, UserRole.approver)
# the preview computes the effective policy and saves nothing: who reads the
# policies may see it (an auditor's POST here is allowed in api/deps.py)
_previewer = require_role(UserRole.admin, UserRole.approver, UserRole.auditor, UserRole.compliance)


class LayerIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: str = Field(pattern="^(org|team|agent)$")
    target_id: Optional[int] = None
    by_team: bool = False
    yaml: Optional[str] = Field(default=None, max_length=policy_doc.MAX_YAML_BYTES)
    document: Optional[Dict[str, Any]] = None
    # the revision the editor started from (0 = the level did not exist)
    revision: Optional[int] = Field(default=None, ge=0)


@router.get("/overview")
async def overview(db: AsyncSession = Depends(get_db), current_user: User = Depends(_reviewer)):
    return await hier_policy.overview(db, current_user.org_id, team_admins.only(current_user))


@router.get("/schema")
async def schema(current_user: User = Depends(_reviewer)):
    return [{"field": f"{s}.{k}", "combine": mode, "type": typ, "range": list(b) if b else None}
            for (s, k), (mode, typ, b) in policy_doc.FIELDS.items()]


@router.get("")
async def get_layer(scope: str = Query(..., pattern="^(org|team|agent)$"), target_id: Optional[int] = None,
                    by_team: bool = False, db: AsyncSession = Depends(get_db),
                    current_user: User = Depends(_reviewer)):
    layer = await hier_policy.get_layer(db, current_user.org_id, scope, target_id, by_team=by_team)
    return hier_policy.layer_out(layer, scope, target_id, by_team)


@router.put("")
async def put_layer(data: LayerIn, db: AsyncSession = Depends(get_db), current_user: User = Depends(_admin)):
    if team_admins.only(current_user) is not None and not data.by_team:
        raise api_error(403, "policy.admins_rules")
    layer, before = await hier_policy.save_layer(db, current_user.org_id, current_user.id, data.scope,
                                                 data.target_id, data.yaml, data.document, data.revision, data.by_team)
    out = hier_policy.layer_out(layer, data.scope, data.target_id, data.by_team)
    entity_id = data.target_id if data.scope != "org" else None
    await AuditService(db).log(current_user.org_id, current_user.id, f"policy_layer_{data.scope}", entity_id,
                               "updated" if before or layer.revision > 1 else "created",
                               {"revision": layer.revision, "before": before, "after": layer.document,
                                **({"by_team": True} if data.by_team else {})})
    return out


@router.post("/preview")
async def preview(data: LayerIn, db: AsyncSession = Depends(get_db), current_user: User = Depends(_previewer)):
    return await hier_policy.preview(db, current_user.org_id, data.scope, data.target_id, data.yaml, data.document,
                                     data.by_team)


@router.get("/effective")
async def effective(agent_id: Optional[int] = None, team_id: Optional[int] = None,
                    db: AsyncSession = Depends(get_db), current_user: User = Depends(_reviewer)):
    agent = None
    if agent_id is not None:
        agent = (await db.execute(select(Agent).where(Agent.id == agent_id, Agent.org_id == current_user.org_id))
                 ).scalar_one_or_none()
        if agent is None:
            raise api_error(404, "agent.not_found")
    elif team_id is not None:
        await hier_policy._target(db, current_user.org_id, "team", team_id)
    levels = await hier_policy.chain(db, current_user.org_id, team_id=team_id, agent=agent)
    return {"levels": levels, "effective": hier_policy.combine(levels)}
