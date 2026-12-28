# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""People a module lets act as an administrator within a team
(services/team_admins.py): asked only where their own role is not enough,
and nothing is let through that the module does not let through."""

import pytest
from sqlalchemy import update

from app.core import modules
from app.core.agent_signing import content_hash
from app.models.agent import Agent
from app.models.agent_action import AgentIncident
from app.models.team import Team
from app.models.user import User
from app.pvp import signed_policy
from app.services import hier_policy
from tests import signer
from tests.conftest import _login, auth_headers
from tests.test_kill_switch import _agent, _stop
from tests.test_policy_release import _release
from tests.test_signed_approvals import _agent as _pay_agent, _check, _gate, _record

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


async def test_the_rules_of_a_team_stand_beside_the_administrators(client, db_session, org_and_users, admin_token, monkeypatch):
    m, token, agents, teams = await _setup(client, db_session, org_and_users, admin_token, monkeypatch)
    h, a, url = auth_headers(token), auth_headers(admin_token), f"{V1}/policy-layers"
    m.open |= {(x, url) for x in ("GET", "PUT")} | {("GET", f"{url}/overview"), ("POST", f"{url}/preview")}
    at = {"scope": "agent", "target_id": agents[0]}

    async def put(who, allow, **more):
        return await client.put(url, json={**at, "document": {"tools": {"allow": allow}}, **more}, headers=who)

    assert (await put(a, ["db.*"])).status_code == 200
    r = await put(h, ["*"])
    assert r.status_code == 403 and r.json()["detail"] == "policy.admins_rules"
    r = await put(h, ["db.read", "mail.send"], by_team=True)
    assert r.status_code == 200 and r.json()["by_team"] and r.json()["revision"] == 1

    # neither replaced the other, and what one refuses the other does not give back
    for by_team, allow in ((False, ["db.*"]), (True, ["db.read", "mail.send"])):
        got = (await client.get(url, params={**at, "by_team": by_team}, headers=h)).json()
        assert got["document"] == {"tools": {"allow": allow}}
    agent = await db_session.get(Agent, agents[0])
    allowed = await hier_policy.for_agent(db_session, agent)
    assert [allowed.refusing("tools.allow", x) for x in ("db.read", "db.drop", "mail.send")] == [
        None, f"agent {agent.name} (own rules)", f"agent {agent.name}"]
    p = (await client.post(f"{url}/preview", json={**at, "by_team": True, "document": {"tools": {"deny": ["db.read"]}}},
                           headers=h)).json()
    assert p["effective"]["fields"]["tools.deny"]["items"][0]["source"].endswith("(own rules)")
    assert (await put(a, ["db.read"], by_team=True, revision=1)).status_code == 200, "an administrator can change them too"
    r = await client.put(url, json={"scope": "org", "by_team": True, "document": {}}, headers=a)
    assert r.status_code == 422

    # the levels that reach their agents, and no other team's
    assert (await client.put(url, json={"scope": "agent", "target_id": agents[1], "document": {"tools": {"deny": ["x"]}}},
                             headers=a)).status_code == 200
    seen = (await client.get(f"{url}/overview", headers=h)).json()
    assert [t["id"] for t in seen["teams"]] == [teams[0].id]
    assert [(x["id"], x["rules"], x["own_rules"]) for x in seen["agents"]] == [(agents[0], 1, 1)]
    assert len((await client.get(f"{url}/overview", headers=a)).json()["agents"]) == 2


async def test_they_decide_held_calls_of_their_agents(client, db_session, org_and_users, admin_token, monkeypatch):
    m, token, _, teams = await _setup(client, db_session, org_and_users, admin_token, monkeypatch)
    inp, h = {"amount": 5}, auth_headers(token)
    signed_policy.forget()
    await signer.signer(client, admin_token)
    before = (await _release(client, admin_token))["in_force"]["number"]
    await _gate(client, admin_token)
    mine, other = [await _pay_agent(client, admin_token) for _ in range(2)]
    for agent, team in ((mine, teams[0]), (other, teams[1])):
        await db_session.execute(update(Agent).where(Agent.id == agent["id"]).values(team_id=team.id))
    await db_session.commit()
    await signer.signer(client, token)      # the passkey first: the release lists it, with the teams
    assert (await _release(client, admin_token))["in_force"]["number"] == before + 1
    signed = await signed_policy.in_force(db_session, org_and_users["org"].id)
    assert signed.manifest["signers"][str(m.person)]["teams"] == [teams[0].id]

    held = {}
    for agent in (mine, other):
        chk = await _check(client, admin_token, agent, inp)
        assert chk["decision"] == "pending_approval", chk
        held[agent["id"]] = (await _record(client, admin_token, agent, chk["check_id"], inp))["id"]
    m.open.add(("GET", f"{V1}/agents/approvals/pending"))
    for i in held.values():
        m.open |= {("GET", f"{V1}/agents/actions/{i}/review")} | {
            ("POST", f"{V1}/agents/actions/{i}/{x}") for x in ("statement", "approve")}
    listed = (await client.get(f"{V1}/agents/approvals/pending", headers=h)).json()
    assert [x["agent_id"] for x in listed] == [mine["id"]]
    says = [(await client.get(f"{V1}/agents/actions/{held[x['id']]}/review", headers=h)).json()["reviewer"]["in_signed_policy"]
            for x in (mine, other)]
    assert says == [True, False]
    # a module that lets through too much: the signed policy still holds them to their teams
    for agent, decision in ((mine, "allowed"), (other, "pending_approval")):
        r = await signer.approve(client, token, held[agent["id"]], content_hash(inp))
        assert r.status_code == 200, r.text
        assert (await _check(client, admin_token, agent, inp))["decision"] == decision
    signed_policy.forget()


async def test_incidents_of_their_teams(client, db_session, org_and_users, admin_token, monkeypatch):
    m, token, agents, _ = await _setup(client, db_session, org_and_users, admin_token, monkeypatch)
    for agent in agents:
        db_session.add(AgentIncident(org_id=org_and_users["org"].id, agent_id=agent, incident_type="x", severity="low"))
    await db_session.commit()
    url = f"{V1}/agents/incidents/"
    got = (await client.get(url, params={"my_teams": True}, headers=auth_headers(token))).json()
    assert [i["agent_id"] for i in got["items"]] == [agents[0]] and got["total"] == 1
    assert (await client.get(url, params={"my_teams": True}, headers=auth_headers(admin_token))).json()["total"] == 0


async def test_without_a_module_nobody_does(client, approver_token):
    assert modules.team_admins() == []
    me = (await client.get(f"{V1}/users/me", headers=auth_headers(approver_token))).json()
    assert me["admin_teams"] == []
