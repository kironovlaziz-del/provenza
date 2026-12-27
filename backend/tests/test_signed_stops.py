# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Who may stop what, and in whose signature: an approver an agent or a team,
signed; an administrator everything, signed or not.
"""

import pytest
from sqlalchemy import select

from app.core.agent_signing import content_hash
from app.models.audit_log import AIAuditLog
from app.models.user import UserRole
from app.services import signing_sessions
from tests import signer
from tests.conftest import auth_headers
from tests.test_kill_switch import A, K, _agent, _assign, _code, _lift, _status, _stop, _team

pytestmark = pytest.mark.asyncio


async def _engaged(db, event_id):
    return (await db.execute(select(AIAuditLog).where(
        AIAuditLog.entity_type == "kill_switch", AIAuditLog.entity_id == event_id,
        AIAuditLog.action == "engaged"))).scalar_one().metadata_json


async def test_an_approver_stops_signed(client, admin_token, approver_token, org_and_users, db_session):
    a = await _agent(client, admin_token)
    # no confirmed sign-in: neither the statement nor the stop
    body = {"scope": "agent", "target_id": a["id"], "reason": "odd payouts"}
    r = await client.post(f"{K}/events/statement", json=body, headers=auth_headers(approver_token))
    assert r.status_code == 403 and _code(r) == "session.not_certified"
    r = await _stop(client, approver_token, "agent", a["id"])
    assert r.status_code == 403 and _code(r) == "session.not_certified"

    await signer.signer(client, approver_token)
    r = await _stop(client, approver_token, "agent", a["id"])       # confirmed, but not signed
    assert r.status_code == 422 and _code(r) == "session.signature_required"
    assert await _status(client, admin_token, a["id"]) == "active"

    r = await signer.stop(client, approver_token, **body)
    assert r.status_code == 201, r.text
    ev, approver = r.json(), org_and_users["approver"]
    assert await _status(client, admin_token, a["id"]) == "suspended"
    st = ev["engage_proof"]["statement"]
    assert (st["type"], st["user_id"], st["agent_id"], st["team_id"], st["reason"]) == (
        "provenza.stop.engage", approver.id, a["id"], None, "odd payouts")
    assert signing_sessions.proof_holds(ev["engage_proof"])
    meta = await _engaged(db_session, ev["id"])
    assert meta["signed"] is True and meta["statement_sha256"] == content_hash(st)

    # giving the agent back stays with administrators
    assert (await _lift(client, approver_token, ev["id"])).status_code == 403
    r = await client.put(f"{A}/{a['id']}", json={"status": "active"}, headers=auth_headers(approver_token))
    assert r.status_code == 403
    assert (await _lift(client, admin_token, ev["id"])).status_code == 200


async def test_an_approver_stops_a_team_not_the_organization(client, admin_token, approver_token):
    team = await _team(client, admin_token, "Signed stops")
    a = await _agent(client, admin_token)
    await _assign(client, admin_token, a["id"], team["id"])
    for scope in ("all_agents", "org_traffic"):
        body = {"scope": scope, "reason": "everything", "confirm": scope}
        r = await signer.stop(client, approver_token, **body)
        assert r.status_code == 403 and _code(r) == "kill_switch.admin_only"
        r = await client.post(f"{K}/events", json=body, headers=auth_headers(approver_token))
        assert r.status_code == 403 and _code(r) == "kill_switch.admin_only"
    r = await signer.stop(client, approver_token, scope="team", target_id=team["id"], reason="odd payouts")
    assert r.status_code == 201, r.text
    assert await _status(client, admin_token, a["id"]) == "suspended"


async def test_the_signature_is_for_this_stop_and_once(client, admin_token, approver_token):
    a, b = await _agent(client, admin_token), await _agent(client, admin_token)
    s, h = await signer.signer(client, approver_token), auth_headers(approver_token)
    body = {"scope": "agent", "target_id": a["id"], "reason": "odd payouts", "terminate_chains": True}
    st = (await client.post(f"{K}/events/statement", json=body, headers=h)).json()["statement"]
    signed = {"statement": st, "signature": s.sign(st)}
    for change in ({"target_id": b["id"]}, {"reason": "another reason"}, {"terminate_chains": False}):
        r = await client.post(f"{K}/events", json={**body, **change, **signed}, headers=h)
        assert r.status_code == 422 and _code(r) == "session.statement_mismatch", change
    r = await client.post(f"{K}/events", json={**body, **signed, "signature": s.sign({**st, "v": 2})}, headers=h)
    assert r.status_code == 403 and _code(r) == "session.bad_signature"
    assert await _status(client, admin_token, a["id"]) == "active"

    r = await client.post(f"{K}/events", json={**body, **signed}, headers=h)
    assert r.status_code == 201, r.text
    assert (await _lift(client, admin_token, r.json()["id"])).status_code == 200
    r = await client.post(f"{K}/events", json={**body, **signed}, headers=h)
    assert r.status_code == 409 and _code(r) == "kill_switch.signature_used"


async def test_an_administrator_stops_with_and_without_a_signature(client, admin_token, db_session):
    a = await _agent(client, admin_token)
    r = await _stop(client, admin_token, "agent", a["id"])      # no passkey at all: a stop never waits for one
    assert r.status_code == 201 and r.json()["engage_proof"] is None
    meta = await _engaged(db_session, r.json()["id"])
    assert meta["signed"] is False and "statement_sha256" not in meta
    assert (await _lift(client, admin_token, r.json()["id"])).status_code == 200

    r = await signer.stop(client, admin_token, scope="all_agents", reason="everything", confirm="all_agents")
    assert r.status_code == 201, r.text
    assert r.json()["engage_proof"]["statement"]["scope"] == "all_agents"
    assert (await _engaged(db_session, r.json()["id"]))["signed"] is True


@pytest.mark.parametrize("role", [UserRole.user, UserRole.auditor, UserRole.compliance])
async def test_nobody_else_stops(client, admin_token, approver_token, org_and_users, db_session, role):
    a = await _agent(client, admin_token)
    org_and_users["approver"].role = role.value
    await db_session.flush()
    for path in ("/events/statement", "/events"):
        r = await client.post(K + path, json={"scope": "agent", "target_id": a["id"], "reason": "because"},
                              headers=auth_headers(approver_token))
        assert r.status_code == 403
    assert await _status(client, admin_token, a["id"]) == "active"
