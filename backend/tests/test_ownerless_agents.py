# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
An agent never acts for nobody (app/services/offboarding.py). An agent whose
owner is not an active person of its organization any more - disabled before
offboarding existed, changed by hand, never set - is not given an
administrator's authority in the owner's place: it is disarmed as offboarding
does (key revoked, suspended, an incident, an audit record) the first time it
calls, or by the hourly sweep if it does not, and comes back only with a new
owner, a new key and reactivation.
"""

import secrets

import pytest
from sqlalchemy import select, update

from app.models.agent import Agent
from app.models.agent_action import AgentIncident
from app.models.audit_log import AIAuditLog
from app.models.user import User
from app.services import offboarding
from tests.conftest import _create_org_with_admin_and_approver, auth_headers

pytestmark = pytest.mark.asyncio

A = "/api/v1/agents"


async def _agent(client, admin_token):
    r = await client.post(f"{A}/register", json={
        "name": "own-" + secrets.token_hex(3), "agent_type": "custom", "capabilities": [], "allowed_tools": [],
        "allowed_models": [], "max_delegation_depth": 1}, headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    return r.json()


async def _person(db, org_id, role="user", status="active"):
    u = User(org_id=org_id, email=f"p-{secrets.token_hex(3)}@provenza.example", name="Person",
             hashed_password="!", role=role, status=status)
    db.add(u)
    await db.flush()
    return u


async def _call(client, agent):
    return await client.get("/api/v1/agent-identity/me", headers={"X-Agent-Key": agent["api_key"]})


def _code(r):
    d = r.json().get("detail")
    return d["code"] if isinstance(d, dict) else d


async def _incidents(db, agent_id):
    return list((await db.execute(select(AgentIncident).where(
        AgentIncident.agent_id == agent_id, AgentIncident.incident_type == offboarding.OWNERLESS_INCIDENT))).scalars())


@pytest.mark.parametrize("how", ["disabled_by_hand", "no_owner"])
async def test_an_agent_without_an_active_owner_is_disarmed_when_it_calls(client, admin_token, db_session,
                                                                         org_and_users, how):
    org_id = org_and_users["org"].id
    agent = await _agent(client, admin_token)
    assert (await _call(client, agent)).status_code == 200            # its owner is the admin who registered it
    if how == "disabled_by_hand":
        owner = await _person(db_session, org_id, role="admin")
        await db_session.execute(update(Agent).where(Agent.id == agent["id"]).values(owner_user_id=owner.id))
        owner.status = "disabled"                                       # not through offboarding
    else:
        await db_session.execute(update(Agent).where(Agent.id == agent["id"]).values(owner_user_id=None))
    await db_session.commit()

    r = await _call(client, agent)
    assert r.status_code == 403 and _code(r) == "agent.owner_inactive", r.text
    row = await db_session.get(Agent, agent["id"])
    await db_session.refresh(row)
    assert row.status == "suspended" and row.api_key_revoked_at is not None
    [inc] = await _incidents(db_session, agent["id"])
    assert inc.severity == "high" and inc.details["via"] == "request" and inc.details["status_before"] == "active"
    rec = (await db_session.execute(select(AIAuditLog).where(
        AIAuditLog.entity_id == agent["id"], AIAuditLog.action == "suspended_without_owner"))).scalar_one()
    assert rec.metadata_json["incident_id"] == inc.id
    # the key is gone: the next call is not even an agent's
    assert (await _call(client, agent)).status_code == 401
    assert len(await _incidents(db_session, agent["id"])) == 1


async def test_the_hourly_sweep_finds_agents_that_do_not_call(client, admin_token, db_session, org_and_users):
    org_id = org_and_users["org"].id
    quiet = await _agent(client, admin_token)
    kept = await _agent(client, admin_token)
    gone = await _person(db_session, org_id, role="admin", status="disabled")
    await db_session.execute(update(Agent).where(Agent.id == quiet["id"]).values(owner_user_id=gone.id))
    await db_session.commit()

    assert await offboarding.sweep_ownerless(db_session) == [quiet["id"]]
    row = await db_session.get(Agent, quiet["id"])
    await db_session.refresh(row)
    assert row.status == "suspended" and row.api_key_revoked_at is not None
    assert [i.details["via"] for i in await _incidents(db_session, quiet["id"])] == ["sweep"]
    assert (await _call(client, kept)).status_code == 200            # an agent with its owner is left alone
    # once disarmed, it is not disarmed again every hour
    assert await offboarding.sweep_ownerless(db_session) == []
    assert len(await _incidents(db_session, quiet["id"])) == 1


async def test_an_admin_gives_it_an_owner_then_a_key_then_switches_it_on(client, admin_token, approver_token,
                                                                         db_session, org_and_users):
    org_id = org_and_users["org"].id
    agent = await _agent(client, admin_token)
    gone = await _person(db_session, org_id, role="admin", status="disabled")
    await db_session.execute(update(Agent).where(Agent.id == agent["id"]).values(owner_user_id=gone.id))
    await db_session.commit()
    assert (await _call(client, agent)).status_code == 403          # disarmed
    h = auth_headers(admin_token)

    # switched back on without an owner: refused, the owner comes first
    r = await client.put(f"{A}/{agent['id']}", json={"status": "active"}, headers=h)
    assert r.status_code == 409 and _code(r) == "agent.owner_inactive", r.text

    # who may own it: an active administrator of this organization, named by an admin
    plain = await _person(db_session, org_id, role="user")
    other = await _create_org_with_admin_and_approver(db_session, org_slug="other-" + secrets.token_hex(2),
                                                      admin_email=f"a-{secrets.token_hex(2)}@other.example",
                                                      approver_email=f"b-{secrets.token_hex(2)}@other.example")
    await db_session.commit()
    url = f"{A}/{agent['id']}/owner"
    assert (await client.put(url, json={"owner_user_id": org_and_users["admin"].id},
                             headers=auth_headers(approver_token))).status_code == 403
    for who, code in ((plain.id, 422), (gone.id, 422), (other["admin"].id, 404)):
        r = await client.put(url, json={"owner_user_id": who}, headers=h)
        assert r.status_code == code, (who, r.text)
    r = await client.put(url, json={"owner_user_id": org_and_users["admin"].id}, headers=h)
    assert r.status_code == 200 and r.json()["owner_user_id"] == org_and_users["admin"].id
    assert r.json()["status"] == "suspended"                         # not switched on by this
    rec = (await db_session.execute(select(AIAuditLog).where(
        AIAuditLog.entity_id == agent["id"], AIAuditLog.action == "owner_changed"))).scalar_one()
    assert rec.metadata_json == {"from": gone.id, "to": org_and_users["admin"].id}

    key = (await client.post(f"/api/v1/agent-identity/agents/{agent['id']}/rotate", headers=h)).json()["api_key"]
    assert (await client.put(f"{A}/{agent['id']}", json={"status": "active"}, headers=h)).status_code == 200
    assert (await _call(client, {"api_key": key})).status_code == 200


async def test_lifting_a_stop_does_not_switch_on_an_agent_whose_owner_left(client, admin_token, db_session,
                                                                          org_and_users):
    from tests import signer

    org_id = org_and_users["org"].id
    agent = await _agent(client, admin_token)
    r = await client.post("/api/v1/kill-switch/events", json={"scope": "agent", "target_id": agent["id"],
                                                              "reason": "incident 7"}, headers=auth_headers(admin_token))
    assert r.status_code == 201, r.text
    gone = await _person(db_session, org_id, role="admin", status="disabled")
    await db_session.execute(update(Agent).where(Agent.id == agent["id"]).values(owner_user_id=gone.id))
    await db_session.commit()
    out = (await signer.lift_stop(client, admin_token, r.json()["id"], "resolved")).json()
    assert out["lift_result"]["restored"] == []
    assert out["lift_result"]["skipped"][0]["why"] == "agent.owner_inactive"
    row = await db_session.get(Agent, agent["id"])
    await db_session.refresh(row)
    assert row.status == "suspended"
