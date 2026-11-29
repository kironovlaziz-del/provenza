# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
An agent's own file and program rules (the egress sensor, BPF LSM):
observed from the start, then the directories it may change and the
programs it may run allowed and enforced from its page, like its network.
"""

import secrets

import pytest
from sqlalchemy import select

from app.models.audit_log import AIAuditLog as AuditLog
from app.models.egress_sensor import EgressWorkload
from app.pvp.policy_bundle import egress_workload_view
from tests.conftest import auth_headers

S = "/api/v1/egress-sensor"
A = "/api/v1/agents"


async def _agent(client, token):
    r = await client.post(f"{A}/register", json={"name": "rules-" + secrets.token_hex(3), "agent_type": "custom",
                                                 "capabilities": ["read"]}, headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()["id"]


async def _sensor(client, token):
    r = await client.post(f"{S}/sensors", json={"name": "rules-" + secrets.token_hex(3)}, headers=auth_headers(token))
    assert r.status_code == 201, r.text
    return {"X-Sensor-Key": r.json()["api_key"]}


def _of(policy, agent_id):
    return next(w for w in policy["workloads"] if w.get("agent_id") == agent_id)


@pytest.mark.asyncio
async def test_a_new_agents_files_and_programs_are_observed(client, admin_token):
    agent = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    w = _of((await client.get(f"{S}/config", headers=key)).json(), agent)
    assert (w["files_mode"], w["exec_mode"], w["write_allow"], w["exec_allow"]) == ("observe", "observe", [], [])

    # a workload an administrator makes has no rules unless asked
    r = await client.post(f"{S}/workloads", headers=auth_headers(admin_token), json={
        "name": "svc-" + secrets.token_hex(3), "cgroup_patterns": ["system.slice/x.service"]})
    assert r.status_code == 201, r.text
    assert (r.json()["files_mode"], r.json()["exec_mode"]) == ("off", "off")


@pytest.mark.asyncio
async def test_what_it_changed_and_ran_is_listed_then_allowed_and_enforced(client, admin_token, db_session):
    h = auth_headers(admin_token)
    agent = await _agent(client, admin_token)
    key = await _sensor(client, admin_token)
    wid = _of((await client.get(f"{S}/config", headers=key)).json(), agent)["id"]
    r = await client.post(f"{S}/violations", headers=key, json={"events": [
        {"workload_id": wid, "action": "observed", "kind": "write", "protocol": "", "dst_name": "/home/a/project",
         "count": 12},
        {"workload_id": wid, "action": "observed", "kind": "write", "protocol": "", "dst_name": "/tmp", "count": 3},
        {"workload_id": wid, "action": "observed", "kind": "write", "protocol": "", "dst_name": "…/deep/er"},
        {"workload_id": wid, "action": "observed", "kind": "exec", "protocol": "", "dst_name": "/usr/bin/git"},
        {"workload_id": wid, "action": "observed", "kind": "exec", "protocol": "", "dst_name": "/usr/bin/git"},
    ]})
    assert r.status_code == 200, r.text

    net = (await client.get(f"{A}/{agent}/network", headers=h)).json()
    writes = {w["path"]: w for w in net["writes"]}
    assert writes["/home/a/project"]["count"] == 12 and writes["/tmp"]["count"] == 3
    assert writes["…/deep/er"]["exact"] is False and writes["/tmp"]["exact"] is True
    assert [(p["path"], p["count"]) for p in net["programs"]] == [("/usr/bin/git", 2)]
    assert net["destinations"] == [], "file events are not destinations"

    # allow and enforce the writes; programs stay observed
    r = await client.post(f"{A}/{agent}/network/rules", headers=h,
                          json={"what": "files", "mode": "enforce", "allow": ["/home/a/project", "/tmp", "/tmp"]})
    assert r.status_code == 200, r.text
    w = r.json()["workload"]
    assert (w["files_mode"], w["write_allow"], w["exec_mode"]) == ("enforce", ["/home/a/project", "/tmp"], "observe")
    p = _of((await client.get(f"{S}/config", headers=key)).json(), agent)
    assert (p["files_mode"], p["write_allow"]) == ("enforce", ["/home/a/project", "/tmp"])

    r = await client.post(f"{A}/{agent}/network/rules", headers=h,
                          json={"what": "exec", "mode": "enforce", "allow": ["/usr/bin/git"]})
    assert r.json()["workload"]["exec_allow"] == ["/usr/bin/git"]

    # back to observe keeps the list
    r = await client.post(f"{A}/{agent}/network/rules", headers=h, json={"what": "exec", "mode": "observe"})
    assert (r.json()["workload"]["exec_mode"], r.json()["workload"]["exec_allow"]) == ("observe", ["/usr/bin/git"])

    audit = (await db_session.execute(select(AuditLog).where(
        AuditLog.entity_type == "egress_workload", AuditLog.entity_id == wid, AuditLog.action == "updated")
        .order_by(AuditLog.id))).scalars().all()
    assert audit[0].metadata_json["changes"]["files_mode"] == {"from": "observe", "to": "enforce"}

    # the signed policy view carries them (a sensor that follows it holds the server to them)
    row = (await db_session.execute(select(EgressWorkload).where(EgressWorkload.id == wid))).scalar_one()
    view = egress_workload_view(row)
    assert (view["files_mode"], view["write_allow"], view["exec_mode"], view["exec_allow"]) == \
        ("enforce", ["/home/a/project", "/tmp"], "observe", ["/usr/bin/git"])


@pytest.mark.asyncio
async def test_the_rules_are_checked(client, admin_token):
    h = auth_headers(admin_token)
    agent = await _agent(client, admin_token)
    for body in (
        {"what": "files", "mode": "enforce"},                           # enforce needs its list
        {"what": "files", "mode": "enforce", "allow": ["relative"]},
        {"what": "exec", "mode": "enforce", "allow": ["/usr/bin/../bin/sh"]},
        {"what": "files", "mode": "strict", "allow": []},
        {"what": "disk", "mode": "observe"},
        {"what": "files", "mode": "enforce", "allow": ["/x"] * 2 + [f"/p{i}" for i in range(500)]},
    ):
        r = await client.post(f"{A}/{agent}/network/rules", headers=h, json=body)
        assert r.status_code == 422, (body, r.text)
    # an empty list is a choice: change nothing
    r = await client.post(f"{A}/{agent}/network/rules", headers=h, json={"what": "files", "mode": "enforce",
                                                                         "allow": []})
    assert r.status_code == 200 and r.json()["workload"]["write_allow"] == []
    r = await client.post(f"{A}/{agent}/network/rules", json={"what": "files", "mode": "off"})
    assert r.status_code == 401


@pytest.mark.asyncio
async def test_an_administrator_edits_the_rules_of_any_workload(client, admin_token):
    h = auth_headers(admin_token)
    r = await client.post(f"{S}/workloads", headers=h, json={"name": "svc-" + secrets.token_hex(3)})
    wid = r.json()["id"]
    r = await client.patch(f"{S}/workloads/{wid}", headers=h,
                           json={"files_mode": "enforce", "write_allow": ["/srv/data"], "exec_mode": "observe"})
    assert r.status_code == 200, r.text
    assert (r.json()["files_mode"], r.json()["write_allow"], r.json()["exec_mode"]) == \
        ("enforce", ["/srv/data"], "observe")
    assert (await client.patch(f"{S}/workloads/{wid}", headers=h,
                               json={"write_allow": ["srv"]})).status_code == 422
