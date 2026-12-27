# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Kill switch: stops at agent, team, all-agents and organization-traffic
level, each lifted on its own, giving back exactly what it stopped.
"""

import secrets

import pytest
from sqlalchemy import select, update

from app.models.agent import Agent
from app.models.audit_log import AIAuditLog
from app.models.delegation import DelegationChain
from app.services import gateway_adapters
from tests.conftest import auth_headers
from tests.test_gateway import FakeProvider, _chat, _cleanup_route, _setup, msgs

pytestmark = pytest.mark.asyncio

K = "/api/v1/kill-switch"
A = "/api/v1/agents"
T = "/api/v1/teams"


@pytest.fixture
def fake(monkeypatch):
    f = FakeProvider()
    monkeypatch.setattr(gateway_adapters, "chat", f)
    return f


def _code(r):
    d = r.json().get("detail")
    return d["code"] if isinstance(d, dict) else d


async def _agent(client, token, name=None):
    r = await client.post(f"{A}/register", headers=auth_headers(token), json={
        "name": name or "ks-" + secrets.token_hex(3), "agent_type": "custom", "capabilities": ["read"],
        "allowed_tools": [], "allowed_models": ["gpt-4o-mini"], "max_delegation_depth": 2})
    assert r.status_code == 200, r.text
    return r.json()


async def _team(client, token, name, **kw):
    r = await client.post(f"{T}/", json={"name": name, **kw}, headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _assign(client, token, agent_id, team_id):
    r = await client.put(f"{A}/{agent_id}/assignment", json={"team_id": team_id, "role_id": None},
                         headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _status(client, token, agent_id):
    return (await client.get(f"{A}/{agent_id}", headers=auth_headers(token))).json()["status"]


async def _stop(client, token, scope, target_id=None, reason="incident 42", **kw):
    body = {"scope": scope, "reason": reason, **kw}
    if target_id is not None:
        body["target_id"] = target_id
    if scope in ("all_agents", "org_traffic") and "confirm" not in kw:
        body["confirm"] = scope
    return await client.post(f"{K}/events", json=body, headers=auth_headers(token))


async def _lift(client, token, event_id, reason="resolved"):
    from tests import signer

    return await signer.lift_stop(client, token, event_id, reason)


async def test_agent_stop_and_undo(client, admin_token, approver_token, db_session):
    h = auth_headers(admin_token)
    a = await _agent(client, admin_token)
    other = await _agent(client, admin_token)
    chain = DelegationChain(org_id=(await db_session.get(Agent, a["id"])).org_id, root_agent_id=a["id"],
                            status="active")
    db_session.add(chain)
    await db_session.flush()

    # an approver only signed (test_an_approver_stops_signed); a reason is required
    assert (await _stop(client, approver_token, "agent", a["id"])).status_code == 403
    r = await _stop(client, admin_token, "agent", a["id"], reason="  ")
    assert r.status_code == 422
    r = await _stop(client, admin_token, "agent")
    assert r.status_code == 422 and _code(r) == "kill_switch.target_required"

    r = await _stop(client, admin_token, "agent", a["id"])
    assert r.status_code == 201, r.text
    ev = r.json()
    assert ev["active"] and [x["id"] for x in ev["agents"]] == [a["id"]] and ev["chains"] == [chain.id]
    assert await _status(client, admin_token, a["id"]) == "suspended"
    assert await _status(client, admin_token, other["id"]) == "active"
    await db_session.refresh(chain)
    assert chain.status == "terminated"

    # the same stop twice is refused; switching the agent on by hand too
    r = await _stop(client, admin_token, "agent", a["id"])
    assert r.status_code == 409 and _code(r) == "kill_switch.already_active"
    r = await client.put(f"{A}/{a['id']}", headers=h, json={"status": "active"})
    assert r.status_code == 409 and _code(r) == "kill_switch.holds_agent"

    # reviewers see it
    ov = (await client.get(K, headers=auth_headers(approver_token))).json()
    assert [e["id"] for e in ov["active"]] == [ev["id"]] and not ov["traffic_stopped"]

    r = await _lift(client, admin_token, ev["id"])
    assert r.status_code == 200, r.text
    out = r.json()
    assert not out["active"] and out["lift_result"]["restored"] == [{"id": a["id"], "name": a["name"]}]
    assert out["lift_result"]["chains_not_resumed"] == 1
    assert await _status(client, admin_token, a["id"]) == "active"
    await db_session.refresh(chain)
    assert chain.status == "terminated"  # chains are not resumed
    r = await _lift(client, admin_token, ev["id"])
    assert r.status_code == 409 and _code(r) == "kill_switch.already_lifted"

    actions = {x.action for x in (await db_session.execute(
        select(AIAuditLog).where(AIAuditLog.entity_type == "kill_switch", AIAuditLog.entity_id == ev["id"])
    )).scalars()}
    # and its receipt, at once when no enforcement point is waited for (tests/test_stop_receipt.py)
    assert actions - {"stop_receipt"} == {"engaged", "lifted"}


async def test_undo_gives_back_only_what_it_stopped(client, admin_token, db_session):
    h = auth_headers(admin_token)
    eng = await _team(client, admin_token, "Eng-" + secrets.token_hex(2))
    ml = await _team(client, admin_token, "ML-" + secrets.token_hex(2), parent_id=eng["id"])
    a = await _agent(client, admin_token)
    b = await _agent(client, admin_token)
    paused = await _agent(client, admin_token)
    outside = await _agent(client, admin_token)
    await _assign(client, admin_token, a["id"], eng["id"])
    await _assign(client, admin_token, b["id"], ml["id"])          # a sub-team is stopped with its team
    await _assign(client, admin_token, paused["id"], ml["id"])
    # suspended by hand before the stop: the stop does not give it back
    assert (await client.put(f"{A}/{paused['id']}", headers=h, json={"status": "suspended"})).status_code == 200

    r = await _stop(client, admin_token, "team", eng["id"])
    assert r.status_code == 201, r.text
    ev = r.json()
    assert sorted(x["id"] for x in ev["agents"]) == sorted([a["id"], b["id"]])
    assert sorted(ev["team_ids"]) == sorted([eng["id"], ml["id"]]) and ev["target_name"] == eng["name"]
    assert await _status(client, admin_token, outside["id"]) == "active"

    # an agent moved into the stopped team stops too, and comes back with it
    await _assign(client, admin_token, outside["id"], ml["id"])
    assert await _status(client, admin_token, outside["id"]) == "suspended"

    # retired meanwhile: skipped on undo
    assert (await client.put(f"{A}/{b['id']}", headers=h, json={"status": "retired"})).status_code == 200

    out = (await _lift(client, admin_token, ev["id"])).json()
    assert sorted(x["id"] for x in out["lift_result"]["restored"]) == sorted([a["id"], outside["id"]])
    assert [x["id"] for x in out["lift_result"]["skipped"]] == [b["id"]]
    assert await _status(client, admin_token, paused["id"]) == "suspended"
    assert await _status(client, admin_token, b["id"]) == "retired"


async def test_overlapping_stops_hand_over(client, admin_token):
    a = await _agent(client, admin_token)
    b = await _agent(client, admin_token)
    one = (await _stop(client, admin_token, "agent", a["id"])).json()
    r = await _stop(client, admin_token, "all_agents", confirm="yes")
    assert r.status_code == 422 and _code(r) == "kill_switch.confirm_required"
    every = (await _stop(client, admin_token, "all_agents")).json()
    assert [x["id"] for x in every["agents"]] == [b["id"]]  # a was already stopped by the first

    # agents created during an organization-wide stop start stopped
    c = await _agent(client, admin_token)
    assert c["status"] == "suspended"

    # lifting the agent stop first: the organization-wide one still holds a, and now gives it back
    out = (await _lift(client, admin_token, one["id"])).json()
    assert out["lift_result"]["restored"] == [] and out["lift_result"]["kept"][0]["id"] == a["id"]
    assert await _status(client, admin_token, a["id"]) == "suspended"
    out = (await _lift(client, admin_token, every["id"])).json()
    assert sorted(x["id"] for x in out["lift_result"]["restored"]) == sorted([a["id"], b["id"], c["id"]])
    for x in (a, b, c):
        assert await _status(client, admin_token, x["id"]) == "active"


async def test_quarantine_release_waits_for_the_stop(client, admin_token, db_session):
    a = await _agent(client, admin_token)
    await db_session.execute(update(Agent).where(Agent.id == a["id"]).values(status="quarantined"))
    await db_session.commit()
    ev = (await _stop(client, admin_token, "all_agents")).json()
    assert ev["agents"] == []  # already stopped by the behaviour monitor: not this stop's to give back
    from tests.test_behavior_monitor import release

    r = await release(client, admin_token, a["id"])
    assert r.status_code == 409 and _code(r) == "kill_switch.holds_agent"
    await _lift(client, admin_token, ev["id"])
    assert await _status(client, admin_token, a["id"]) == "quarantined"


async def test_org_traffic_stops_the_gateway(client, admin_token, db_session, fake):
    a, pid, rid = await _setup(client, admin_token, db_session)
    try:
        assert (await _chat(client, a, msgs(("user", "hi")))).status_code == 200
        r = await _stop(client, admin_token, "org_traffic", confirm="all_agents")
        assert r.status_code == 422
        ev = (await _stop(client, admin_token, "org_traffic")).json()
        assert a["id"] in [x["id"] for x in ev["agents"]]
        ov = (await client.get(K, headers=auth_headers(admin_token))).json()
        assert ov["traffic_stopped"] and ov["all_agents_stopped"]

        r = await _chat(client, a, msgs(("user", "hi")))
        assert r.status_code == 503 and r.json()["error"]["code"] == "kill_switch"
        assert await _status(client, admin_token, a["id"]) == "suspended"

        await _lift(client, admin_token, ev["id"])
        assert (await _chat(client, a, msgs(("user", "hi again")))).status_code == 200
    finally:
        await _cleanup_route(client, admin_token, rid)


async def test_gateway_refuses_while_traffic_stopped(client, admin_token, db_session, fake):
    """Even an agent that is somehow active gets no gateway call during a traffic stop."""
    a, pid, rid = await _setup(client, admin_token, db_session)
    try:
        ev = (await _stop(client, admin_token, "org_traffic")).json()
        await db_session.execute(update(Agent).where(Agent.id == a["id"]).values(status="active"))
        await db_session.commit()
        r = await _chat(client, a, msgs(("user", "hi")))
        assert r.status_code == 503 and r.json()["error"]["code"] == "kill_switch"
        assert fake.calls == []
        await _lift(client, admin_token, ev["id"])
    finally:
        await _cleanup_route(client, admin_token, rid)


async def test_agent_page_kill_is_a_stop(client, admin_token):
    a = await _agent(client, admin_token)
    r = await client.post(f"{A}/{a['id']}/kill", json={"reason": "leaked key", "cascade": True},
                          headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    event_id = r.json()["event_id"]
    events = (await client.get(f"{K}/events", headers=auth_headers(admin_token))).json()
    assert events[0]["id"] == event_id and events[0]["scope"] == "agent" and events[0]["reason"] == "leaked key"
    await _lift(client, admin_token, event_id)
    assert await _status(client, admin_token, a["id"]) == "active"


async def test_team_stop_follows_the_hierarchy(client, admin_token):
    h = auth_headers(admin_token)
    top = await _team(client, admin_token, "Top-" + secrets.token_hex(2))
    other = await _team(client, admin_token, "Other-" + secrets.token_hex(2))
    a = await _agent(client, admin_token)
    b = await _agent(client, admin_token)
    await _assign(client, admin_token, a["id"], top["id"])
    await _assign(client, admin_token, b["id"], other["id"])
    ev = (await _stop(client, admin_token, "team", top["id"])).json()

    # moved out of the stopped team: still held until the stop is lifted
    await _assign(client, admin_token, a["id"], None)
    r = await client.put(f"{A}/{a['id']}", headers=h, json={"status": "active"})
    assert r.status_code == 409 and _code(r) == "kill_switch.holds_agent"

    # a sub-team made after the stop is covered
    late = await _team(client, admin_token, "Late-" + secrets.token_hex(2), parent_id=top["id"])
    c = await _agent(client, admin_token)
    await _assign(client, admin_token, c["id"], late["id"])
    assert await _status(client, admin_token, c["id"]) == "suspended"

    # a running team moved under the stopped one stops with its agents
    r = await client.patch(f"{T}/{other['id']}", json={"parent_id": top["id"]}, headers=h)
    assert r.status_code == 200, r.text
    assert await _status(client, admin_token, b["id"]) == "suspended"

    out = (await _lift(client, admin_token, ev["id"])).json()
    assert sorted(x["id"] for x in out["lift_result"]["restored"]) == sorted([a["id"], b["id"], c["id"]])


async def test_killing_twice_is_not_an_error(client, admin_token):
    a = await _agent(client, admin_token)
    body = {"reason": "leaked key", "cascade": True}
    first = await client.post(f"{A}/{a['id']}/kill", json=body, headers=auth_headers(admin_token))
    again = await client.post(f"{A}/{a['id']}/kill", json=body, headers=auth_headers(admin_token))
    assert again.status_code == 200 and again.json()["event_id"] == first.json()["event_id"]


async def test_retiring_a_stopped_agent_ends_its_own_stop(client, admin_token):
    """Retired is final: a stop of that agent alone has nothing left to hold, so
    it ends - recorded, marked retired - instead of staying in force for good. A
    team or organization-wide stop holds others too and stays."""
    h = auth_headers(admin_token)
    a = await _agent(client, admin_token)
    b = await _agent(client, admin_token)
    team = await _team(client, admin_token, "ks-retire-" + secrets.token_hex(3))
    await _assign(client, admin_token, a["id"], team["id"])
    await _assign(client, admin_token, b["id"], team["id"])
    own_a = (await _stop(client, admin_token, "agent", a["id"])).json()
    own_b = (await _stop(client, admin_token, "agent", b["id"])).json()
    team_stop = (await _stop(client, admin_token, "team", team["id"])).json()

    r = await client.put(f"{A}/{a['id']}", json={"status": "retired"}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "retired"

    active = {e["id"] for e in (await client.get(K, headers=h)).json()["active"]}
    assert own_a["id"] not in active                       # ended
    assert {own_b["id"], team_stop["id"]} <= active        # another agent's stop, the team's: untouched
    ended = next(e for e in (await client.get(f"{K}/events", headers=h)).json() if e["id"] == own_a["id"])
    assert ended["lift_reason"] == "Agent retired" and ended["lift_result"]["retired"] is True
    assert ended["lift_result"]["restored"] == [] and ended["lifted_by_email"]
    assert await _status(client, admin_token, a["id"]) == "retired"   # nothing given back

    audit = (await client.get("/api/v1/audit-logs", params={"entity_type": "kill_switch"}, headers=h)).json()
    items = audit["items"] if isinstance(audit, dict) else audit
    assert any(x["entity_id"] == own_a["id"] and x["action"] == "lifted" for x in items)

    # lifting the team stop later gives back b only after its own stop; a stays retired
    await _lift(client, admin_token, team_stop["id"])
    assert await _status(client, admin_token, a["id"]) == "retired"
    assert await _status(client, admin_token, b["id"]) == "suspended"


async def test_retiring_an_agent_without_a_stop_changes_no_stop(client, admin_token):
    h = auth_headers(admin_token)
    a = await _agent(client, admin_token)
    other = await _agent(client, admin_token)
    held = (await _stop(client, admin_token, "agent", other["id"])).json()
    r = await client.put(f"{A}/{a['id']}", json={"status": "retired"}, headers=h)
    assert r.status_code == 200, r.text
    assert [e["id"] for e in (await client.get(K, headers=h)).json()["active"]] == [held["id"]]


async def test_lifting_is_signed_by_an_administrators_passkey(client, admin_token, approver_token, db_session):
    """A stop is lifted only with a statement naming it and the reason, signed
    with the administrator's session key that their passkey certified; the
    proof is kept with the event and checks without the server."""
    from app.services import signing_sessions
    from tests import signer

    a = await _agent(client, admin_token)
    ev = (await _stop(client, admin_token, "agent", a["id"])).json()
    other = (await _stop(client, admin_token, "agent", (await _agent(client, admin_token))["id"])).json()
    base = f"{K}/events/{ev['id']}/lift"
    h = auth_headers(admin_token)

    # a session its passkey has not certified gets no statement; an approver none at all
    r = await client.post(base + "/statement", json={"reason": "ok"}, headers=h)
    assert r.status_code == 403 and _code(r) == "session.not_certified", r.text
    assert (await client.post(base + "/statement", json={}, headers=auth_headers(approver_token))).status_code == 403

    s = await signer.signer(client, admin_token)
    # unsigned: refused
    r = await client.post(base, json={"reason": "ok"}, headers=h)
    assert r.status_code == 422
    st = (await client.post(base + "/statement", json={"reason": "fixed"}, headers=h)).json()["statement"]
    assert st["type"] == "provenza.stop.lift" and st["event_id"] == ev["id"] and st["reason"] == "fixed"
    # a statement for this stop lifts no other, nor this one with another reason or a bad signature
    for target, body in (
        (other["id"], {"reason": "fixed", "statement": st, "signature": s.sign(st)}),
        (ev["id"], {"reason": "other", "statement": st, "signature": s.sign(st)}),
        (ev["id"], {"reason": "fixed", "statement": st, "signature": s.sign(dict(st, reason="x"))}),
    ):
        r = await client.post(f"{K}/events/{target}/lift", json=body, headers=h)
        assert r.status_code in (403, 422), r.text
    assert await _status(client, admin_token, a["id"]) == "suspended"

    r = await client.post(base, json={"reason": "fixed", "statement": st, "signature": s.sign(st)}, headers=h)
    assert r.status_code == 200, r.text
    out = r.json()
    assert not out["active"] and await _status(client, admin_token, a["id"]) == "active"
    assert out["lift_proof"]["statement"] == st and signing_sessions.proof_holds(out["lift_proof"])
    # the same signature again: already lifted
    r = await client.post(base, json={"reason": "fixed", "statement": st, "signature": s.sign(st)}, headers=h)
    assert r.status_code == 409 and _code(r) == "kill_switch.already_lifted"
    rec = (await db_session.execute(select(AIAuditLog).where(
        AIAuditLog.entity_type == "kill_switch", AIAuditLog.entity_id == ev["id"],
        AIAuditLog.action == "lifted"))).scalar_one()
    assert rec.metadata_json["statement_sha256"] and "terms" not in st and "terms" not in rec.metadata_json


@pytest.mark.asyncio
async def test_terms_a_module_adds_are_signed_with_the_lift(client, admin_token, db_session, org_and_users):
    from types import SimpleNamespace

    from app.services import kill_switch, signing_sessions
    from tests import signer

    a = await _agent(client, admin_token)
    ev = (await _stop(client, admin_token, "agent", a["id"])).json()
    s = await signer.signer(client, admin_token)
    st = (await client.post(f"{K}/events/{ev['id']}/lift/statement", json={"reason": "ok"},
                            headers=auth_headers(admin_token))).json()["statement"]
    # what came with the statement but was not offered lifts nothing
    more = dict(st, terms={"until": 1})
    r = await client.post(f"{K}/events/{ev['id']}/lift", headers=auth_headers(admin_token),
                          json={"reason": "ok", "statement": more, "signature": s.sign(more)})
    assert r.status_code == 422 and _code(r) == "session.statement_mismatch"

    session = await db_session.get(signing_sessions.SigningSession, st["session_id"])
    user = SimpleNamespace(id=st["user_id"], org_id=st["org_id"], _signing_session=session)
    event = await kill_switch.lift_signed(db_session, user, ev["id"], "ok", more, s.sign(more), terms={"until": 1})
    await kill_switch.record_lifted(db_session, user.id, event)
    assert event.lift_proof["statement"]["terms"] == {"until": 1}
    rec = (await db_session.execute(select(AIAuditLog).where(
        AIAuditLog.entity_type == "kill_switch", AIAuditLog.entity_id == ev["id"],
        AIAuditLog.action == "lifted"))).scalar_one()
    assert rec.metadata_json["terms"] == {"until": 1}


@pytest.mark.asyncio
async def test_a_quiet_stop_is_recorded_all_the_same(client, admin_token, db_session, monkeypatch):
    """For a stop a module makes and lifts itself, on a permission signed beforehand."""
    from app.services import kill_switch

    sent = []

    async def notify(db, event, lifted):
        sent.append((event.id, lifted))

    monkeypatch.setattr(kill_switch, "notify", notify)
    a = await _agent(client, admin_token)
    org_id = (await db_session.get(Agent, a["id"])).org_id
    for quiet in (True, False):
        event = await kill_switch.engage(db_session, org_id, None, "agent", a["id"], "a test")
        await kill_switch.record_engaged(db_session, None, event, {"test": 1}, quiet=quiet)
        event = await kill_switch.lift(db_session, org_id, None, event.id, "over")
        event.lift_proof = {"statement": {"type": "a permission"}}
        await kill_switch.record_lifted(db_session, None, event, {"test": 1}, quiet=quiet)
        records = (await db_session.execute(select(AIAuditLog).where(
            AIAuditLog.entity_type == "kill_switch", AIAuditLog.entity_id == event.id,
            AIAuditLog.action.in_(("engaged", "lifted"))).order_by(AIAuditLog.id))).scalars().all()
        assert [(r.action, r.metadata_json["test"]) for r in records] == [("engaged", 1), ("lifted", 1)]
        assert sent == ([] if quiet else [(event.id, False), (event.id, True)])
