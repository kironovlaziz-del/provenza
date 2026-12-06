# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
What becomes of an agent's processes when it is stopped (the sensor freezes
or kills them, sensor/internal/daemon/contain.go), how quickly the sensors
learn of it (GET /config?wait=N, a long poll), and the record of what the
sensor did (POST /containment -> the audit log).
"""

import secrets
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from app.api import egress_sensor as api
from app.models.agent import Agent
from app.models.agent_action import AgentIncident
from app.models.audit_log import AIAuditLog as AuditLog
from app.services import egress_sensor as svc
from tests.conftest import auth_headers

S = "/api/v1/egress-sensor"
A = "/api/v1/agents"
K = "/api/v1/kill-switch"


async def _agent(client, token):
    r = await client.post(f"{A}/register", json={"name": "proc-" + secrets.token_hex(3), "agent_type": "custom",
                                                 "capabilities": ["read"]}, headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _sensor(client, token):
    r = await client.post(f"{S}/sensors", json={"name": "proc-" + secrets.token_hex(3)}, headers=auth_headers(token))
    assert r.status_code == 201, r.text
    return {"X-Sensor-Key": r.json()["api_key"]}


async def _config(client, key, etag=None, wait=0):
    headers = dict(key)
    if etag:
        headers["If-None-Match"] = etag
    return await client.get(f"{S}/config", headers=headers, params={"wait": wait} if wait else None)


def _of(policy, agent_id):
    return next(w for w in policy["workloads"] if w.get("agent_id") == agent_id)


@pytest.mark.asyncio
async def test_the_processes_follow_the_agent(client, admin_token, db_session):
    h = auth_headers(admin_token)
    agent = await _agent(client, admin_token)
    other = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)

    r = await _config(client, key)
    w = _of(r.json(), agent["id"])
    assert w["processes"] == "run" and not w["isolated"]
    etag = r.headers["ETag"]

    # quarantined (automatic containment may be a false alarm): frozen
    await db_session.execute(update(Agent).where(Agent.id == agent["id"]).values(status="quarantined"))
    r = await _config(client, key, etag)
    assert r.status_code == 200, "the sensors must notice: a new version"
    w = _of(r.json(), agent["id"])
    assert (w["processes"], w["isolated"], w["isolated_reason"]) == ("freeze", True, "agent_quarantined")
    assert _of(r.json(), other["id"])["processes"] == "run"

    # suspended by hand: frozen too
    await db_session.execute(update(Agent).where(Agent.id == agent["id"]).values(status="active"))
    assert (await client.put(f"{A}/{agent['id']}", headers=h, json={"status": "suspended"})).status_code == 200
    r = await _config(client, key)
    assert _of(r.json(), agent["id"])["processes"] == "freeze"
    etag = r.headers["ETag"]

    # the kill switch for that agent: killed - and a new version although it
    # was already isolated for the same reason
    assert (await client.put(f"{A}/{agent['id']}", headers=h, json={"status": "active"})).status_code == 200
    r = await client.post(f"{K}/events", json={"scope": "agent", "target_id": agent["id"], "reason": "incident 7"},
                          headers=h)
    assert r.status_code == 201, r.text
    event_id = r.json()["id"]
    r = await _config(client, key, etag)
    assert r.status_code == 200
    w = _of(r.json(), agent["id"])
    assert (w["processes"], w["isolated_reason"]) == ("kill", "agent_suspended")
    assert _of(r.json(), other["id"])["processes"] == "run"

    # lifted: running again (the sensor thaws what it froze)
    from tests import signer

    token = h["Authorization"].split(" ", 1)[1]
    assert (await signer.lift_stop(client, token, event_id, "resolved")).status_code == 200
    r = await _config(client, key)
    w = _of(r.json(), agent["id"])
    assert w["processes"] == "run" and not w["isolated"]

    # retired: killed
    await db_session.execute(update(Agent).where(Agent.id == agent["id"]).values(status="retired"))
    assert _of((await _config(client, key)).json(), agent["id"])["processes"] == "kill"


@pytest.mark.asyncio
async def test_stopping_the_organizations_ai_traffic_kills_every_agent(client, admin_token):
    agent = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    r = await client.post(f"{S}/workloads", headers=auth_headers(admin_token), json={
        "name": "a-service", "cgroup_patterns": ["system.slice/app.service"], "dns": "off", "mode": "observe",
        "egress_allow": [], "ingress_allow": []})
    assert r.status_code == 201, r.text
    service = r.json()["id"]
    r = await client.post(f"{K}/events", json={"scope": "org_traffic", "reason": "stop", "confirm": "org_traffic"},
                          headers=auth_headers(admin_token))
    assert r.status_code == 201, r.text
    workloads = {w["id"]: w for w in (await _config(client, key)).json()["workloads"]}
    assert all(w["isolated"] and w["isolated_reason"] == "org_traffic_stopped" for w in workloads.values())
    assert _of({"workloads": list(workloads.values())}, agent["id"])["processes"] == "kill"
    # a service an administrator governs, not an agent: its network only
    assert workloads[service]["processes"] == "run"


@pytest.mark.asyncio
async def test_a_long_poll_waits_for_a_change(client, admin_token, monkeypatch):
    monkeypatch.setattr(api, "LONG_POLL_STEP", 0.05)
    await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    r = await _config(client, key)
    etag = r.headers["ETag"]
    assert api.LONG_POLL_HEADER not in r.headers, "not held: no version to wait on"

    # nothing changes: 304 after the wait, and the sensor is told it was held
    start = time.monotonic()
    r = await _config(client, key, etag, wait=1)
    assert r.status_code == 304
    assert r.headers.get(api.LONG_POLL_HEADER) == "1"
    assert time.monotonic() - start >= 0.9

    # a change during the wait: answered at once with the new policy
    real = svc.policy_version
    calls = []

    async def changes(db, org_id):
        calls.append(1)
        v = await real(db, org_id)
        return v if len(calls) < 3 else v + "-changed"

    monkeypatch.setattr(svc, "policy_version", changes)
    start = time.monotonic()
    r = await _config(client, key, etag, wait=20)
    assert r.status_code == 200 and r.headers.get(api.LONG_POLL_HEADER) == "1"
    assert time.monotonic() - start < 5

    # without wait: answered at once, as before
    monkeypatch.setattr(svc, "policy_version", real)
    r = await _config(client, key, etag)
    assert r.status_code == 304 and api.LONG_POLL_HEADER not in r.headers
    assert (await client.get(f"{S}/config", headers=key, params={"wait": 26})).status_code == 422


@pytest.mark.asyncio
async def test_what_the_sensor_did_is_in_the_audit_log(client, admin_token, db_session):
    agent = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    wid = _of((await _config(client, key)).json(), agent["id"])["id"]
    when = (datetime.now(timezone.utc) - timedelta(seconds=5)).replace(microsecond=0)
    events = [
        {"workload_id": wid, "action": "frozen", "cgroup": "system.slice/agent.service", "processes": 3,
         "ts": when.isoformat()},
        {"workload_id": wid, "action": "killed", "cgroup": "system.slice/agent.service", "processes": 3},
        {"workload_id": wid, "action": "refused", "cgroup": "system.slice/sshd.service", "processes": 1,
         "reason": "Provenza's own or one of the host's core services"},
        {"workload_id": 999999, "action": "frozen", "cgroup": "x.service", "processes": 1},
    ]
    r = await client.post(f"{S}/containment", json={"events": events}, headers=key)
    assert r.status_code == 200, r.text
    assert r.json() == {"accepted": 3, "dropped": 1}

    rows = (await db_session.execute(select(AuditLog).where(
        AuditLog.entity_type == "egress_workload", AuditLog.entity_id == wid,
        AuditLog.action.like("processes_%")).order_by(AuditLog.id))).scalars().all()
    assert [a.action for a in rows] == ["processes_frozen", "processes_killed",
                                        "processes_not_stopped"]
    meta = rows[0].metadata_json
    assert meta["cgroup"] == "system.slice/agent.service" and meta["processes"] == 3
    assert meta["agent_id"] == agent["id"] and meta["at"] == when.isoformat()

    incidents = (await db_session.execute(select(AgentIncident).where(
        AgentIncident.agent_id == agent["id"], AgentIncident.incident_type == "agent_processes_not_stopped"))
    ).scalars().all()
    assert len(incidents) == 1 and incidents[0].details["action"] == "refused"

    bad = await client.post(f"{S}/containment", headers=key,
                            json={"events": [{"workload_id": wid, "action": "paused", "cgroup": "a"}]})
    assert bad.status_code == 422
    assert (await client.post(f"{S}/containment", json={"events": []})).status_code == 401


@pytest.mark.asyncio
async def test_an_attempt_to_get_away_from_the_sensor_is_a_critical_incident(client, admin_token, db_session):
    agent = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    wid = _of((await _config(client, key)).json(), agent["id"])["id"]
    r = await client.post(f"{S}/violations", headers=key, json={"events": [
        {"workload_id": wid, "action": "blocked", "kind": "cgroup_write", "protocol": "", "comm": "sh"},
        {"workload_id": wid, "action": "blocked", "kind": "connect", "protocol": "tcp",
         "dst_ip": "203.0.113.9", "dst_port": 443},
    ]})
    assert r.status_code == 200, r.text
    rows = (await db_session.execute(select(AgentIncident).where(
        AgentIncident.agent_id == agent["id"], AgentIncident.incident_type == svc.INCIDENT_TYPE))).scalars().all()
    by_kind = {i.details["kind"]: i.severity for i in rows}
    assert by_kind == {"cgroup_write": "critical", "connect": "high"}


@pytest.mark.asyncio
async def test_an_attempt_to_get_away_quarantines_the_agent(client, admin_token, db_session):
    agent = await _agent(client, admin_token)
    other = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    policy = (await _config(client, key)).json()
    wid, other_wid = _of(policy, agent["id"])["id"], _of(policy, other["id"])["id"]
    r = await client.post(f"{S}/violations", headers=key, json={"events": [
        {"workload_id": wid, "action": "blocked", "kind": "secret_read", "protocol": "",
         "dst_name": "/home/alice/.ssh/id_ed25519", "comm": "cat"},
        {"workload_id": wid, "action": "blocked", "kind": "file_write", "protocol": "", "dst_name": "/etc/cron.d/x"},
        # an ordinary refusal on another agent: no quarantine for that
        {"workload_id": other_wid, "action": "blocked", "kind": "connect", "protocol": "tcp",
         "dst_ip": "203.0.113.9", "dst_port": 443},
    ]})
    assert r.status_code == 200, r.text
    status_ = dict((await db_session.execute(select(Agent.id, Agent.status).where(
        Agent.id.in_((agent["id"], other["id"]))))).all())
    assert status_ == {agent["id"]: "quarantined", other["id"]: "active"}
    q = (await db_session.execute(select(AgentIncident).where(
        AgentIncident.agent_id == agent["id"], AgentIncident.incident_type == "rogue_agent_quarantined"))
    ).scalars().all()
    assert len(q) == 1
    contained = q[0].details.get("contained") or q[0].details
    assert "sensor_attempt" in str(contained) and "/home/alice/.ssh/id_ed25519" in str(contained)

    # the policy now freezes its processes
    w = _of((await _config(client, key)).json(), agent["id"])
    assert (w["processes"], w["isolated_reason"]) == ("freeze", "agent_quarantined")


@pytest.mark.asyncio
async def test_no_quarantine_when_automatic_containment_is_off(client, admin_token, db_session, monkeypatch):
    from app.services import containment

    real = containment._settings

    async def off(db, org_id):
        return {**(await real(db, org_id)), "containment_enabled": False}

    monkeypatch.setattr(containment, "_settings", off)
    agent = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    wid = _of((await _config(client, key)).json(), agent["id"])["id"]
    r = await client.post(f"{S}/violations", headers=key, json={"events": [
        {"workload_id": wid, "action": "blocked", "kind": "mount", "protocol": ""}]})
    assert r.status_code == 200, r.text
    assert (await db_session.execute(select(Agent.status).where(Agent.id == agent["id"]))).scalar_one() == "active"
    severities = (await db_session.execute(select(AgentIncident.severity).where(
        AgentIncident.agent_id == agent["id"], AgentIncident.incident_type == svc.INCIDENT_TYPE))).scalars().all()
    assert severities == ["critical"]
