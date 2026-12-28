# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The policy hierarchy: organization -> team (-> its parent teams first) ->
agent, each level a document of core/policy_doc.py, combined so that lower
levels can only tighten.

A team and an agent can have a second level right after the administrators'
one: the rules the team set for itself (`by_team`, services/team_admins.py).
It is one more level like any other, so it only tightens too.

Where it applies:
  * gateway (gateway_service): limits, models, providers - for the
    calling agent, on top of the gateway settings (which take part as the
    topmost level, "gateway settings");
  * agent actions (agent_audit -> agent_policy_engine): tools allow / deny /
    require approval, argument rules, models, delegation depth.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple

from fastapi import status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import policy_doc
from app.core.errors import api_error
from app.core.policy_doc import Effective, PolicyDocError
from app.models.agent import Agent
from app.models.policy_layer import PolicyLayer
from app.models.team import Team

SCOPES = ("org", "team", "agent")
GATEWAY_SOURCE = "gateway settings"
ORG_SOURCE = "organization"
BY_TEAM = " (own rules)"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def doc_error(e: PolicyDocError):
    return api_error(status.HTTP_422_UNPROCESSABLE_ENTITY, e.code, path=e.path, detail=e.detail)


def parse(yaml_text: Optional[str], document: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], str]:
    """(validated document, YAML to keep). YAML wins when both are given:
    it is what the admin typed, comments included."""
    try:
        if yaml_text is not None:
            return policy_doc.from_yaml(yaml_text), yaml_text
        doc = policy_doc.validate(document or {})
        return doc, policy_doc.to_yaml(doc)
    except PolicyDocError as e:
        raise doc_error(e)


def layer_out(layer: Optional[PolicyLayer], scope: str, target_id: Optional[int],
              by_team: bool = False) -> Dict[str, Any]:
    if layer is None:
        return {"scope": scope, "by_team": by_team, "team_id": target_id if scope == "team" else None,
                "agent_id": target_id if scope == "agent" else None, "document": {}, "yaml": "", "revision": 0,
                "updated_at": None, "updated_by": None}
    return {"scope": layer.scope, "by_team": layer.by_team, "team_id": layer.team_id, "agent_id": layer.agent_id,
            "document": layer.document or {}, "yaml": layer.source_yaml or policy_doc.to_yaml(layer.document or {}),
            "revision": layer.revision,
            "updated_at": layer.updated_at.isoformat() if layer.updated_at else None, "updated_by": layer.updated_by}


async def _target(db: AsyncSession, org_id: int, scope: str, target_id: Optional[int]):
    """The team or agent a level belongs to, in this organization."""
    if scope not in SCOPES:
        raise api_error(status.HTTP_422_UNPROCESSABLE_ENTITY, "policy.bad_scope")
    if scope == "org":
        if target_id is not None:
            raise api_error(status.HTTP_422_UNPROCESSABLE_ENTITY, "policy.bad_scope")
        return None
    if target_id is None:
        raise api_error(status.HTTP_422_UNPROCESSABLE_ENTITY, "policy.target_required")
    model = Team if scope == "team" else Agent
    row = (await db.execute(select(model).where(model.id == target_id, model.org_id == org_id))).scalar_one_or_none()
    if row is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "team.not_found" if scope == "team" else "agent.not_found")
    return row


def _where(org_id: int, scope: str, target_id: Optional[int], by_team: bool):
    q = select(PolicyLayer).where(PolicyLayer.org_id == org_id, PolicyLayer.scope == scope,
                                  PolicyLayer.by_team == by_team)
    if scope == "team":
        q = q.where(PolicyLayer.team_id == target_id)
    elif scope == "agent":
        q = q.where(PolicyLayer.agent_id == target_id)
    return q


async def get_layer(db: AsyncSession, org_id: int, scope: str, target_id: Optional[int],
                    lock: bool = False, by_team: bool = False) -> Optional[PolicyLayer]:
    await _target(db, org_id, scope, target_id)
    if by_team and scope == "org":
        raise api_error(status.HTTP_422_UNPROCESSABLE_ENTITY, "policy.bad_scope")
    q = _where(org_id, scope, target_id, by_team)
    if lock:
        q = q.with_for_update().execution_options(populate_existing=True)
    return (await db.execute(q)).scalar_one_or_none()


async def save_layer(db: AsyncSession, org_id: int, user_id: int, scope: str, target_id: Optional[int],
                     yaml_text: Optional[str], document: Optional[Dict[str, Any]],
                     expected_revision: Optional[int], by_team: bool = False) -> Tuple[PolicyLayer, Dict[str, Any]]:
    """Write a level. expected_revision: the revision the editor started from
    (0 for a level that did not exist) - a concurrent change is refused
    rather than silently overwritten. Returns (layer, document before)."""
    doc, source = parse(yaml_text, document)
    layer = await get_layer(db, org_id, scope, target_id, lock=True, by_team=by_team)
    current = layer.revision if layer else 0
    if expected_revision is not None and expected_revision != current:
        raise api_error(status.HTTP_409_CONFLICT, "policy.stale", current=current)
    before = dict(layer.document or {}) if layer else {}
    now = _now()
    if layer is None:
        layer = PolicyLayer(org_id=org_id, scope=scope, team_id=target_id if scope == "team" else None,
                            agent_id=target_id if scope == "agent" else None, by_team=by_team,
                            document=doc, source_yaml=source, revision=1, updated_by=user_id, created_at=now, updated_at=now)
        try:
            async with db.begin_nested():  # added inside: begin_nested() flushes first
                db.add(layer)
                await db.flush()
        except IntegrityError:
            raise api_error(status.HTTP_409_CONFLICT, "policy.stale", current=1)
    else:
        layer.document, layer.source_yaml = doc, source
        layer.revision = current + 1
        layer.updated_by, layer.updated_at = user_id, now
        await db.flush()
    return layer, before


# --------------------------------------------------------------------------- the chain
def _gateway_level(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """The gateway settings, as the topmost level of the hierarchy."""
    return {"limits": {"requests_per_minute": int(cfg["rpm_per_agent"]),
                       "max_tokens": int(cfg["max_tokens_cap"])}}


async def _team_chain(db: AsyncSession, org_id: int, team_id: Optional[int]) -> List[Team]:
    """The team and its parents, topmost first."""
    out: List[Team] = []
    seen = set()
    current = team_id
    while current is not None and current not in seen and len(out) < 20:
        seen.add(current)
        t = (await db.execute(select(Team).where(Team.id == current, Team.org_id == org_id))).scalar_one_or_none()
        if t is None:
            break
        out.append(t)
        current = t.parent_id
    return list(reversed(out))


def _both(source: str, scope: str, target: int, doc_of) -> List[Dict[str, Any]]:
    """The administrators' level and, when it has rules, the team's own."""
    out = [{"source": source, "scope": scope, "id": target, "document": doc_of(scope, target)}]
    own = doc_of(scope, target, True)
    if own:
        out.append({"source": source + BY_TEAM, "scope": scope, "id": target, "by_team": True, "document": own})
    return out


async def chain(db: AsyncSession, org_id: int, *, team_id: Optional[int] = None, agent: Optional[Agent] = None,
                gateway: bool = True, draft: Optional[Tuple[str, Optional[int], bool, Dict[str, Any]]] = None,
                signed=None) -> List[Dict[str, Any]]:
    """The levels that govern an agent (or a team's agents), topmost first:
    [{"source", "scope", "id", "document"}]. `draft` (scope, target id,
    by_team, document) replaces that level's stored document - for previews.
    `signed` (app/pvp/signed_policy.py): the levels and teams of the signed
    policy instead of the working copy."""
    if signed is not None:
        return signed_chain(signed, team_id=team_id, agent=agent, gateway=gateway)
    rows = {(r.scope, r.team_id if r.scope == "team" else r.agent_id, r.by_team): r for r in (await db.execute(
        select(PolicyLayer).where(PolicyLayer.org_id == org_id))).scalars()}

    def doc_of(scope: str, target: Optional[int], by_team: bool = False) -> Dict[str, Any]:
        if draft is not None and draft[:3] == (scope, target, by_team):
            return draft[3]
        r = rows.get((scope, target, by_team))
        return dict(r.document or {}) if r else {}

    levels: List[Dict[str, Any]] = []
    if gateway:
        from app.services.gateway_service import GatewayService

        levels.append({"source": GATEWAY_SOURCE, "scope": "gateway", "id": None,
                       "document": _gateway_level(await GatewayService(db).settings(org_id))})
    levels.append({"source": ORG_SOURCE, "scope": "org", "id": None, "document": doc_of("org", None)})
    if agent is not None:
        team_id = agent.team_id
    for t in await _team_chain(db, org_id, team_id):
        levels += _both(f"team {t.name}", "team", t.id, doc_of)
    if agent is not None:
        levels += _both(f"agent {agent.name}", "agent", agent.id, doc_of)
    return levels


def signed_chain(signed, *, team_id: Optional[int] = None, agent=None, gateway: bool = True) -> List[Dict[str, Any]]:
    """chain() over a signed policy alone - no database (app/pvp/bundle_eval.py,
    and the enforcement points that evaluate the bundle themselves)."""
    levels: List[Dict[str, Any]] = []
    if gateway:
        levels.append({"source": GATEWAY_SOURCE, "scope": "gateway", "id": None,
                       "document": _gateway_level(signed.gateway_settings())})
    levels.append({"source": ORG_SOURCE, "scope": "org", "id": None, "document": signed.layer("org", None)})
    if agent is not None:
        team_id = agent.team_id
    teams, seen, current = [], set(), team_id
    while current is not None and current not in seen and len(teams) < 20:
        seen.add(current)
        t = signed.team(current)
        if t is None:
            break
        teams.append((current, t))
        current = t.get("parent_id")
    for tid, t in reversed(teams):
        levels += _both(f"team {t['name']}", "team", tid, signed.layer)
    if agent is not None:
        levels += _both(f"agent {agent.name}", "agent", agent.id, signed.layer)
    return levels


def engine_rules(levels: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Optional[int]]:
    """Levels as agent_policy_engine custom policies - one per level that has
    tool, argument or model rules, so every level must pass on its own (and a refusal
    names the level) - and the delegation depth limit."""
    policies: List[Dict[str, Any]] = []
    for lv in levels:
        doc = lv["document"]
        tools, models = doc.get("tools") or {}, doc.get("models") or {}
        rules: Dict[str, Any] = {}
        if "allow" in tools:
            rules["allow_only_tool_patterns"] = tools["allow"]
        if tools.get("deny"):
            rules["deny_tool_patterns"] = tools["deny"]
        if tools.get("require_approval"):
            rules["require_approval_tool_patterns"] = tools["require_approval"]
        if tools.get("arguments"):
            rules["argument_rules"] = tools["arguments"]
        if "allow" in models:
            rules["allow_only_model_patterns"] = models["allow"]
        if rules:
            policies.append({"id": None, "name": f"{lv['source']} policy", "rules": rules})
    return policies, Effective(combine(levels)).limit("limits.max_delegation_depth")


def combine(levels: List[Dict[str, Any]]) -> Dict[str, Any]:
    return policy_doc.resolve([(lv["source"], lv["document"]) for lv in levels])


async def for_agent(db: AsyncSession, agent: Agent) -> Effective:
    """Everything that governs this agent, combined - with the signed policy,
    once the organization has one in force: both levels' chains, so the
    stricter value of each applies (lower levels can only tighten)."""
    from app.pvp import signed_policy

    levels = await chain(db, agent.org_id, agent=agent)
    signed = await signed_policy.in_force(db, agent.org_id)
    if signed is not None:
        view, _ = signed.agent(agent)
        if view is not None:
            levels = [dict(lv, source=f"signed {lv['source']}") for lv in
                      await chain(db, agent.org_id, agent=view, signed=signed)] + levels
    return Effective(combine(levels))


async def engine_policies(db: AsyncSession, agent: Agent, signed=None) -> Tuple[List[Dict[str, Any]], Optional[int]]:
    """The hierarchy as agent_policy_engine custom policies - one per level
    that has tool or model rules, so every level must pass on its own (and a
    refusal names the level) - and the delegation depth limit. `signed`:
    of the signed policy instead of the working copy."""
    return engine_rules(await chain(db, agent.org_id, agent=agent, gateway=False, signed=signed))


async def preview(db: AsyncSession, org_id: int, scope: str, target_id: Optional[int],
                  yaml_text: Optional[str], document: Optional[Dict[str, Any]],
                  by_team: bool = False) -> Dict[str, Any]:
    """What the level would be and what it would make the effective policy,
    without saving. Errors come back in the answer, not as an HTTP error, so
    the editor can show them next to the text."""
    target = await _target(db, org_id, scope, target_id)
    try:
        doc = policy_doc.from_yaml(yaml_text) if yaml_text is not None else policy_doc.validate(document or {})
    except PolicyDocError as e:
        return {"ok": False, "error": {"code": e.code, "path": e.path, "detail": e.detail}}
    levels = await chain(db, org_id, team_id=target_id if scope == "team" else None,
                         agent=target if scope == "agent" else None, draft=(scope, target_id, by_team, doc))
    return {"ok": True, "document": doc, "yaml": policy_doc.to_yaml(doc), "levels": levels,
            "effective": combine(levels)}


async def with_parents(db: AsyncSession, org_id: int, teams: Iterable[int]) -> FrozenSet[int]:
    """These teams and every team above them: whose rules reach their agents."""
    return frozenset([t.id for i in teams for t in await _team_chain(db, org_id, i)])


async def overview(db: AsyncSession, org_id: int, only: Optional[FrozenSet[int]] = None) -> Dict[str, Any]:
    """Which levels have rules: for the page's tree. `only`: the levels that
    reach the agents of these teams, not every team's."""
    rows = list((await db.execute(select(PolicyLayer).where(PolicyLayer.org_id == org_id))).scalars())
    teams = list((await db.execute(select(Team).where(Team.org_id == org_id).order_by(Team.name))).scalars())
    if only is not None:
        seen = await with_parents(db, org_id, only)
        teams = [t for t in teams if t.id in seen]
        mine = set((await db.execute(select(Agent.id).where(Agent.org_id == org_id, Agent.team_id.in_(only)))).scalars())
        rows = [r for r in rows if r.scope != "agent" or r.agent_id in mine]
    agent_ids = {r.agent_id for r in rows if r.scope == "agent"}
    names = dict((await db.execute(select(Agent.id, Agent.name).where(Agent.id.in_(agent_ids)))).all()) \
        if agent_ids else {}

    def count(doc: Dict[str, Any]) -> int:
        return sum(len(v) for k, v in (doc or {}).items() if isinstance(v, dict))

    def rules(scope: str, target: int) -> Dict[str, int]:
        """The administrators' rules at this level and the team's own."""
        here = {r.by_team: count(r.document) for r in rows
                if r.scope == scope and (r.team_id if scope == "team" else r.agent_id) == target}
        return {"rules": here.get(False, 0), "own_rules": here.get(True, 0)}

    return {
        "org": next(({"rules": count(r.document), "revision": r.revision} for r in rows if r.scope == "org"),
                    {"rules": 0, "revision": 0}),
        "teams": [{"id": t.id, "name": t.name, "parent_id": t.parent_id, **rules("team", t.id)} for t in teams],
        "agents": [{"id": i, "name": names.get(i), **n} for i in sorted(agent_ids)
                   if any((n := rules("agent", i)).values())],
    }
