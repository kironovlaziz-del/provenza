# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Team administrators: people who, without being administrators of the
organization, act as one within the teams they answer for.

Provenza itself has none. A module (docs/modules.md) says who they are and
what they may do, with an object that has

    async teams(db, user) -> the ids of the teams this person administers
    async may(request, db, user, teams) -> True to let this one request through

`may` is asked only where the person's own role is not enough and an
administrator's would be (api/deps.require_role), and everything it does not
let through stays refused: a new endpoint is closed to them until the module
opens it. A request let through this way sees only what concerns their teams
(only()). They sign like administrators and approvers, so they sign in with a
signing session (services/signing_sessions.py), and a second factor is asked
of them where it is asked of those who review.
"""

from typing import FrozenSet, List, Optional, Tuple

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import modules
from app.models.user import User, UserRole

# an administrator needs no team, and who oversees (auditor, compliance) changes nothing
ROLES = (UserRole.user.value, UserRole.approver.value)


async def teams_of(db: AsyncSession, user: User) -> FrozenSet[int]:
    """The teams this person administers, asked once per request."""
    known = getattr(user, "_admin_teams", None)
    if known is None:
        ids: set = set()
        if user.role in ROLES and user.status == "active":
            for m in modules.team_admins():
                ids.update(await m.teams(db, user))
        known = user._admin_teams = frozenset(ids)
    return known


async def may(request: Request, db: AsyncSession, user: User) -> bool:
    """Whether a module lets this request of a team administrator through."""
    teams = await teams_of(db, user)
    if not teams:
        return False
    for m in modules.team_admins():
        if await m.may(request, db, user, teams):
            user._only_teams = teams
            return True
    return False


async def listed(db: AsyncSession, org_id: int) -> List[Tuple[User, FrozenSet[int]]]:
    """Everyone whose own role decides nothing and who administers teams, with those teams (the signed
    policy lists them beside the administrators and approvers, app/pvp/policy_bundle.py)."""
    if not modules.team_admins():
        return []
    people = (await db.execute(select(User).where(
        User.org_id == org_id, User.role == UserRole.user.value, User.status == "active").order_by(User.id))).scalars()
    out = []
    for u in list(people):
        ids: set = set()
        for m in modules.team_admins():
            ids.update(await m.teams(db, u))
        if ids:
            out.append((u, frozenset(ids)))
    return out


def only(user: User) -> Optional[FrozenSet[int]]:
    """The teams an answer has to stay within; None when the person's own role let them in."""
    return getattr(user, "_only_teams", None)
