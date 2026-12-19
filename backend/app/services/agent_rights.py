# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
What an agent may do - computed by the server, never taken from the caller.

Rights of an agent:
  - outside any chain: what it was registered with (capabilities, allowed_tools);
  - inside a chain: what the hop that brought it in delegated, narrowed to
    what it was registered with. The chain's root acts with its own
    registration. An agent that is neither the root nor reached by a hop is
    NOT a member and has no rights in that chain.

Rights only shrink along a chain (monotonic delegation): every hop is
checked against the delegating agent's rights in the same chain, and every
agent is additionally capped by its own registration.

Rights live only as long as every grant on the way to the root holds. A
hop counts only while the agent that made it is active and neither end of
it has been stopped (kill switch) since it was made: stopping an agent in
the middle of a chain cuts off everything it handed on, and lifting the
stop gives none of it back - resuming is a new grant, not a restore, so
the agents delegate again. Branches that do not pass through the stopped
agent keep working.

Tools: a hop may name the tools it hands over (a subset of the delegating
agent's tools). Once a hop on the way named tools, they only narrow from
there - a hop that names none inherits that list. Until then each agent uses
its own registered tools, so an orchestrator without tools can still
delegate to workers that have them; capabilities (required by tools through
the Tool Registry) remain the boundary.

What an action needs is derived from the Tool Registry: every entry that
matches the tool (its exact name and any glob) lists capabilities required
to call it (`required_capabilities`); the action needs all of them. Callers
no longer declare capabilities for their actions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent
from app.models.delegation import DelegationChain, DelegationHop


def _set(items: Optional[Iterable[str]]) -> set:
    return {str(x) for x in items} if items else set()


@dataclass
class Rights:
    member: bool
    capabilities: List[str] = field(default_factory=list)
    tools: List[str] = field(default_factory=list)
    depth: int = 0                       # 0 = root / no chain
    expires_at: Optional[datetime] = None
    via_hop_id: Optional[int] = None
    # True once some hop on the way named its tools: from then on tools only
    # narrow. False = the agent uses its own registered tools.
    tools_narrowed: bool = False
    # a grant on the way to the root no longer holds: (reason code, agent id)
    blocked: Optional[Tuple[str, int]] = None


def own_rights(agent: Agent) -> Rights:
    return Rights(member=True, capabilities=sorted(_set(agent.capabilities)),
                  tools=sorted(_set(agent.allowed_tools)), depth=0)


async def incoming_hop(db: AsyncSession, chain_id: int, agent_id: int) -> Optional[DelegationHop]:
    """The latest hop that brought the agent into the chain (its current grant)."""
    return (await db.execute(
        select(DelegationHop)
        .where(DelegationHop.chain_id == chain_id, DelegationHop.to_agent_id == agent_id)
        .order_by(DelegationHop.id.desc())
        .limit(1)
    )).scalar_one_or_none()


def hop_rights(agent: Agent, hop: DelegationHop) -> Rights:
    caps = _set(hop.delegated_capabilities) & _set(agent.capabilities)
    # None: no hop on the way named tools - the agent's own registered tools
    narrowed = hop.delegated_tools is not None
    tools = (_set(hop.delegated_tools) & _set(agent.allowed_tools)) if narrowed else _set(agent.allowed_tools)
    return Rights(member=True, capabilities=sorted(caps), tools=sorted(tools), depth=hop.depth,
                  expires_at=hop.expires_at, via_hop_id=hop.id, tools_narrowed=narrowed)


def _aware(t: Optional[datetime]) -> Optional[datetime]:
    from datetime import timezone

    return t if t is None or t.tzinfo else t.replace(tzinfo=timezone.utc)


async def _stopped_since(db: AsyncSession, org_id: int, agent_id: int, since: Optional[datetime]) -> bool:
    from app.services.kill_switch import last_stop_at

    stopped = _aware(await last_stop_at(db, org_id, agent_id))
    return stopped is not None and since is not None and _aware(since) <= stopped


# a chain is never deeper than this; the walk stops here whatever the data says
MAX_WALK = 64


async def grant_refusal(db: AsyncSession, chain: DelegationChain, agent: Agent,
                        hop: Optional[DelegationHop]) -> Optional[Tuple[str, int]]:
    """Walk from the agent's incoming hop to the root: (code, agent id) for
    the first grant that no longer holds, else None."""
    seen: set = set()
    current = agent.id
    while hop is not None and hop.id not in seen and len(seen) < MAX_WALK:
        seen.add(hop.id)
        if await _stopped_since(db, chain.org_id, current, hop.created_at):
            return "chain.stopped_since_delegation", current
        delegator = hop.from_agent_id
        state = (await db.execute(select(Agent.status).where(Agent.id == delegator))).scalar_one_or_none()
        if state != "active":
            return "chain.delegator_inactive", delegator
        if await _stopped_since(db, chain.org_id, delegator, hop.created_at):
            return "chain.stopped_since_delegation", delegator
        current = delegator
        hop = await incoming_hop(db, chain.id, current)
    return None


async def rights_in_chain(db: AsyncSession, agent: Agent, chain: Optional[DelegationChain]) -> Rights:
    if chain is None:
        return own_rights(agent)
    hop = await incoming_hop(db, chain.id, agent.id)
    if hop is not None:
        rights = hop_rights(agent, hop)
        rights.blocked = await grant_refusal(db, chain, agent, hop)
        return rights
    if chain.root_agent_id == agent.id:
        return own_rights(agent)
    return Rights(member=False)


async def required_capabilities(db: AsyncSession, org_id: int, tool: Optional[str]) -> List[str]:
    """Capabilities the Tool Registry requires for calling `tool`: the union
    over EVERY matching entry - the exact name and all globs. (Taking only
    the most specific one would let an auto-discovered exact entry, which
    requires nothing, shadow a "stripe.*" entry that requires "payments".)"""
    if not tool:
        return []
    import fnmatch

    from app.models.tool_registry import ToolRegistryEntry

    entries = (await db.execute(
        select(ToolRegistryEntry.pattern, ToolRegistryEntry.required_capabilities)
        .where(ToolRegistryEntry.org_id == org_id, ToolRegistryEntry.required_capabilities.is_not(None))
    )).all()
    need: set = set()
    for pattern, caps in entries:
        if pattern == tool or fnmatch.fnmatchcase(tool, pattern):
            need |= _set(caps)
    return sorted(need)
