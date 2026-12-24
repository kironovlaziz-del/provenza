# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The organization's own protected places (docs/egress-lockdown.md): named by a
module, sent to the sensors per workload, part of the signed policy; a refused
protected path is an incident, a trap also quarantines the agent.
"""

import pytest
from sqlalchemy import select

from app.core import modules
from app.models.agent import Agent
from app.models.agent_action import AgentIncident
from app.pvp import policy_bundle
from tests.conftest import auth_headers
from tests.test_agent_rules import S, _agent, _of, _sensor

pytestmark = pytest.mark.asyncio


@pytest.fixture
def named(monkeypatch):
    """What two modules name, by agent id."""
    first, second = {}, {}

    def provider(places):
        async def f(db, org_id, workloads):
            return {w.id: places[w.agent_id] for w in workloads if w.agent_id in places}
        return f

    monkeypatch.setattr(modules, "sensor_places", lambda: [provider(first), provider(second)])
    return first, second


async def _config(client, key, etag=None):
    return await client.get(f"{S}/config", headers={**key, **({"If-None-Match": etag} if etag else {})})


async def test_places_reach_the_sensor_and_the_signed_policy(client, admin_token, db_session, org_and_users, named):
    held, free = await _agent(client, admin_token), await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    r = await _config(client, key)
    etag = r.headers["etag"]
    assert "places" not in _of(r.json(), held), "nothing named: the policy is as before"
    assert (await _config(client, key, etag)).status_code == 304

    named[0][held] = [{"path": "/srv/finance", "mode": "observe"}, {"path": "/srv/bait", "mode": "protect"}]
    named[1][held] = [{"path": "/srv/bait", "mode": "trap"}]
    r = await _config(client, key, etag)
    assert r.status_code == 200, "no workload was edited, and the sensor still hears of it"
    want = [{"path": "/srv/bait", "mode": "trap"}, {"path": "/srv/finance", "mode": "observe"}]
    assert _of(r.json(), held)["places"] == want
    assert "places" not in _of(r.json(), free)
    assert (await _config(client, key, r.headers["etag"])).status_code == 304

    signed = (await policy_bundle.bundle_content(db_session, org_and_users["org"].id))["egress_workloads"]
    of = {w["agent_id"]: w for w in signed.values()}
    assert of[held]["places"] == want and "places" not in of[free]


@pytest.mark.parametrize("path", ["/", "relative", "/srv/../etc", "/srv/"])
async def test_a_path_a_sensor_would_refuse_never_reaches_it(client, admin_token, db_session, org_and_users, named, path):
    from app.services import egress_sensor

    named[0][await _agent(client, admin_token)] = [{"path": path, "mode": "protect"}]
    with pytest.raises(ValueError):
        await egress_sensor.build_policy(db_session, org_and_users["org"].id)


@pytest.mark.parametrize("kind,severity,status", [("protected_path", "high", "active"), ("trap", "critical", "quarantined")])
async def test_a_touch_is_an_incident_and_a_trap_quarantines(client, admin_token, db_session, kind, severity, status):
    agent = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    wid = _of((await _config(client, key)).json(), agent)["id"]
    r = await client.post(f"{S}/violations", headers=key, json={"events": [
        {"workload_id": wid, "action": "blocked", "kind": kind, "protocol": "", "dst_name": "/srv/x", "comm": "cat"}]})
    assert r.status_code == 200, r.text
    db_session.expire_all()
    inc = (await db_session.execute(select(AgentIncident).where(
        AgentIncident.agent_id == agent, AgentIncident.incident_type == "egress_violation"))).scalars().one()
    assert (inc.severity, inc.details["kind"], inc.details["dst_name"]) == (severity, kind, "/srv/x")
    assert (await db_session.get(Agent, agent)).status == status
    assert (await client.get(f"/api/v1/agents/{agent}", headers=auth_headers(admin_token))).status_code == 200


async def test_an_observed_place_is_listed_and_raises_nothing(client, admin_token, db_session):
    agent = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    wid = _of((await _config(client, key)).json(), agent)["id"]
    r = await client.post(f"{S}/violations", headers=key, json={"events": [
        {"workload_id": wid, "action": "observed", "kind": "protected_path", "dst_name": "/srv/x", "comm": "cat"}]})
    assert r.status_code == 200, r.text
    db_session.expire_all()
    assert not (await db_session.execute(select(AgentIncident).where(
        AgentIncident.agent_id == agent, AgentIncident.incident_type == "egress_violation"))).first()
    assert (await db_session.get(Agent, agent)).status == "active"
    seen = (await client.get(f"{S}/violations?workload_id={wid}", headers=auth_headers(admin_token))).json()
    assert "/srv/x" in str(seen)


async def test_a_sensor_says_what_became_of_the_places(client, admin_token, db_session, org_and_users):
    from app.models.egress_sensor import EgressSensor

    key, org = await _sensor(client, admin_token), org_and_users["org"].id
    kept = [{"path": "/srv/finance", "state": "held"}, {"path": "/srv/later", "state": "waiting"}]

    async def beat(**more):
        r = await client.post(f"{S}/heartbeat", headers=key, json={"hostname": "h", **more})
        assert r.status_code == 200, r.text
        db_session.expire_all()
        return (await db_session.execute(select(EgressSensor.places).where(
            EgressSensor.org_id == org))).scalar_one()

    assert await beat() is None, "an older sensor says nothing"
    odd = [{"path": "srv", "state": "held"}, {"path": "/srv/y", "state": "?"}, {"state": "held"}, {"path": 7}]
    assert await beat(places=[*({**k, "more": 1} for k in kept), *odd]) == kept
    assert await beat() == kept, "not sent: as last sent"
    assert await beat(places=[]) == []
