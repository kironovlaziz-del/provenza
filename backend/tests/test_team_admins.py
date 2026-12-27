# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""People a module lets act as an administrator within a team
(services/team_admins.py): asked only where their own role is not enough,
and nothing is let through that the module does not let through."""

import pytest
from sqlalchemy import update

from app.core import modules
from app.models.agent import Agent
from app.models.team import Team
from app.models.user import User
from tests.conftest import _login, auth_headers
from tests.test_kill_switch import _agent, _stop

pytestmark = pytest.mark.asyncio
V1 = "/api/v1"


class Module:
    def __init__(self, person, teams):
        self.person, self.ids, self.open, self.asked = person, teams, set(), []

    async def teams(self, db, user):
        return self.ids if user.id == self.person else []

    async def may(self, request, db, user, teams):
        self.asked.append((request.method, request.url.path, set(teams)))
        return (request.method, request.url.path) in self.open


async def _setup(client, db, org_and_users, admin_token, monkeypatch, role="user"):
    org, person = org_and_users["org"], org_and_users["approver"]
    person.role = role
    teams = [Team(org_id=org.id, name=n) for n in ("mine", "other")]
    db.add_all(teams)
    await db.commit()
    agents = [(await _agent(client, admin_token))["id"] for _ in range(3)]
    for agent, team in zip(agents, (teams[0].id, teams[1].id, None)):
        await db.execute(update(Agent).where(Agent.id == agent).values(team_id=team))
    await db.commit()
    m = Module(person.id, [teams[0].id])
    monkeypatch.setattr(modules, "team_admins", lambda: [m])
    return m, await _login(client, org.slug, person.email, org_and_users["password"]), agents, teams


async def test_only_what_the_module_lets_through(client, db_session, org_and_users, admin_token, monkeypatch):
    m, token, agents, teams = await _setup(client, db_session, org_and_users, admin_token, monkeypatch)
    h, url = auth_headers(token), f"{V1}/agents/{agents[0]}"
    assert (await client.get(f"{V1}/users/me", headers=h)).json()["admin_teams"] == [teams[0].id]
    assert m.asked == [], "asked only where a role is not enough"
    r = await client.put(url, json={"allowed_tools": ["db.read"]}, headers=h)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "rbac.insufficient_role"
    assert m.asked == [("PUT", url, {teams[0].id})]
    m.open.add(("PUT", url))
    r = await client.put(url, json={"allowed_tools": ["db.read"]}, headers=h)
    assert r.status_code == 200 and r.json()["allowed_tools"] == ["db.read"]
    # who administers no team is not even asked about
    m.ids, m.asked = [], []
    assert (await client.put(url, json={}, headers=h)).status_code == 403 and m.asked == []


@pytest.mark.parametrize("role", ["auditor", "compliance"])
async def test_who_oversees_administers_no_team(client, db_session, org_and_users, admin_token, monkeypatch, role):
    m, token, agents, _ = await _setup(client, db_session, org_and_users, admin_token, monkeypatch, role)
    url = f"{V1}/agents/{agents[0]}"
    m.open.add(("PUT", url))
    assert (await client.get(f"{V1}/users/me", headers=auth_headers(token))).json()["admin_teams"] == []
    assert (await client.put(url, json={}, headers=auth_headers(token))).status_code == 403


async def test_their_lists_keep_to_their_teams(client, db_session, org_and_users, admin_token, monkeypatch):
    m, token, agents, teams = await _setup(client, db_session, org_and_users, admin_token, monkeypatch)
    h, a = auth_headers(token), auth_headers(admin_token)
    m.open |= {("GET", f"{V1}/kill-switch"), ("GET", f"{V1}/kill-switch/events"), ("GET", f"{V1}/agent-enrollment/tokens")}
    stops = [(await _stop(client, admin_token, *t)).json()["id"] for t in (
        ("agent", agents[0]), ("agent", agents[1]), ("team", teams[0].id), ("team", teams[1].id), ("all_agents",))]
    mine = {stops[0], stops[2], stops[4]}
    assert {e["id"] for e in (await client.get(f"{V1}/kill-switch/events", headers=h)).json()} == mine
    o = (await client.get(f"{V1}/kill-switch", headers=h)).json()
    assert {e["id"] for e in o["active"]} == mine and o["agents"] == {"suspended": 1}
    assert len((await client.get(f"{V1}/kill-switch", headers=a)).json()["active"]) == 5
    made = [(await client.post(f"{V1}/agent-enrollment/tokens", json=b, headers=a)).json()["id"] for b in (
        {"team_id": teams[0].id}, {"team_id": teams[1].id}, {}, {"purpose": "rekey", "agent_id": agents[0]},
        {"purpose": "rekey", "agent_id": agents[1]})]
    got = {t["id"] for t in (await client.get(f"{V1}/agent-enrollment/tokens", headers=h)).json()}
    assert got == {made[0], made[3]}


async def test_they_sign_in_like_who_signs_and_can_answer_for_their_agents(
        client, db_session, org_and_users, admin_token, monkeypatch):
    m, token, agents, _ = await _setup(client, db_session, org_and_users, admin_token, monkeypatch)
    assert (await client.get(f"{V1}/auth/session", headers=auth_headers(token))).json()["signing"]
    for agent, status in ((agents[0], 200), (agents[1], 422), (agents[2], 422)):
        r = await client.put(f"{V1}/agents/{agent}/owner", json={"owner_user_id": m.person}, headers=auth_headers(admin_token))
        assert r.status_code == status, r.text
    # an agent runs on behalf of its owner, and gets nothing of this
    assert (await db_session.get(User, m.person)).role == "user"
    key = "k" * 40
    from app.core.security import hash_api_key

    await db_session.execute(update(Agent).where(Agent.id == agents[0]).values(api_key_hash=hash_api_key(key), api_key_revoked_at=None))
    await db_session.commit()
    m.open.add(("PUT", f"{V1}/agents/{agents[0]}"))
    r = await client.put(f"{V1}/agents/{agents[0]}", json={}, headers={"X-Agent-Key": key})
    assert r.status_code == 403


async def test_without_a_module_nobody_does(client, approver_token):
    assert modules.team_admins() == []
    me = (await client.get(f"{V1}/users/me", headers=auth_headers(approver_token))).json()
    assert me["admin_teams"] == []
