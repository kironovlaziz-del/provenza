# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Stop receipts (app/services/stop_receipt.py): a stop notes the enforcement
points it must reach, each acknowledges it signed with its own key, and the
receipt - sealed in the audit log - says who acknowledged, who was not
reached, and what the server did itself (calls waiting for a person closed,
approvals not used yet voided). The signed policy's manifest lists the
sensors' keys, as it lists the proxies'.
"""

import base64
import importlib.util
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select, update

from app.core.agent_signing import canonical_bytes, key_fingerprint
from app.models.approval import AgentActionApproval
from app.models.audit_log import AIAuditLog
from app.models.kill_switch import KillSwitchEvent, StopAcknowledgement
from app.pvp import signed_policy
from app.services import audit_proofs, stop_receipt
from tests import signer
from tests.conftest import auth_headers

S = "/api/v1/egress-sensor"
E = "/api/v1/egress"
P = "/api/v1/egress-proxy"
A = "/api/v1/agents"
K = "/api/v1/kill-switch"
ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("provenza_audit_tool_stop", ROOT / "tools" / "provenza_audit.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)


@pytest.fixture(autouse=True)
def _fresh_cache():
    signed_policy.forget()
    yield
    signed_policy.forget()


class Key:
    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = base64.b64encode(self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()

    def ack(self, org_id, stop_id, point, point_id, holds=None, at=None):
        st = {"type": "provenza.stop.ack", "v": 1, "org_id": org_id, "stop_id": stop_id, "point": point,
              "point_id": point_id, "acknowledged_at": at or int(time.time()), "holds": holds or {}}
        return {"statement": st, "signature": base64.b64encode(self.key.sign(canonical_bytes(st))).decode()}


async def _agent(client, token, tools=()):
    r = await client.post(f"{A}/register", json={"name": "stop-" + secrets.token_hex(3), "agent_type": "custom",
                                                 "capabilities": ["read"], "allowed_tools": list(tools)},
                          headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _sensor(client, token, key=None):
    r = await client.post(f"{S}/sensors", json={"name": "stop-" + secrets.token_hex(3)}, headers=auth_headers(token))
    assert r.status_code == 201, r.text
    h = {"X-Sensor-Key": r.json()["api_key"]}
    if key is not None:
        r = await client.post(f"{S}/key", json={"public_key": key.public}, headers=h)
        assert r.status_code == 200, r.text
    return h


async def _proxy(client, token, key=None):
    r = await client.post(f"{E}/proxies", json={"name": "stop-" + secrets.token_hex(3)}, headers=auth_headers(token))
    assert r.status_code == 200, r.text
    h = {"X-Proxy-Key": r.json()["key"]}
    if key is not None:
        r = await client.post(f"{P}/key", json={"public_key": key.public}, headers=h)
        assert r.status_code == 200, r.text
    return h, r.json()


async def _stop(client, token, scope, target_id=None):
    body = {"scope": scope, "reason": "incident 42"}
    if target_id is not None:
        body["target_id"] = target_id
    if scope in ("all_agents", "org_traffic"):
        body["confirm"] = scope
    r = await client.post(f"{K}/events", json=body, headers=auth_headers(token))
    assert r.status_code == 201, r.text
    return r.json()


async def _receipt(client, token, stop_id):
    r = await client.get(f"{K}/events/{stop_id}/receipt", headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _ids(client, h, path):
    r = await client.get(path, headers=h)
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------------------- keys

async def test_a_sensor_registers_its_own_key_once(client, admin_token, db_session):
    k = Key()
    h = await _sensor(client, admin_token, k)
    assert (await client.post(f"{S}/key", json={"public_key": k.public}, headers=h)).status_code == 200
    r = await client.post(f"{S}/key", json={"public_key": Key().public}, headers=h)
    assert r.status_code == 409 and r.json()["detail"] == "egress_sensor.key_changed"
    assert (await client.post(f"{S}/key", json={"public_key": "A" * 44}, headers=h)).status_code == 422
    assert (await client.post(f"{S}/key", json={"public_key": k.public})).status_code == 401
    rows = (await db_session.execute(select(AIAuditLog).where(AIAuditLog.action == "key_registered",
                                                              AIAuditLog.entity_type == "egress_sensor"))).scalars()
    assert [r.metadata_json["key_fingerprint"] for r in rows] == [key_fingerprint(k.public)]


async def test_the_signed_manifest_lists_a_sensors_key(client, admin_token):
    from tests.test_policy_release import _prepare

    k = Key()
    await _sensor(client, admin_token, k)
    bare = await _sensor(client, admin_token)
    await signer.signer(client, admin_token)
    draft = await _prepare(client, admin_token)
    r = await client.get(f"/api/v1/policy-releases/{draft['id']}", headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    sensors = r.json()["manifest"]["egress_sensors"]
    with_key = [s for s in sensors.values() if s.get("key_fingerprint")]
    assert [s["key_fingerprint"] for s in with_key] == [key_fingerprint(k.public)]
    assert sum(1 for s in sensors.values() if "key_fingerprint" not in s) >= 1   # one without: unchanged
    assert bare


# ---------------------------------------------------------------------------- what a stop expects

async def test_a_stop_notes_its_points_and_tells_them(client, admin_token, db_session):
    agent = await _agent(client, admin_token)
    sk, pk = Key(), Key()
    sensor = await _sensor(client, admin_token, sk)
    proxy, _ = await _proxy(client, admin_token, pk)
    bare_proxy, _ = await _proxy(client, admin_token)          # no key: cannot acknowledge
    stop = await _stop(client, admin_token, "agent", agent["id"])

    acks = {(a["point"], a["status"]) for a in (await _receipt(client, admin_token, stop["id"]))["acknowledgements"]}
    assert ("egress_sensor", "expected") in acks and ("egress_proxy", "expected") in acks
    assert ("egress_proxy", "no_key") in acks

    policy = await _ids(client, sensor, f"{S}/config")
    mine = [s for s in policy["stops"] if s["id"] == stop["id"]]
    assert len(mine) == 1 and mine[0]["workloads"], "the agent's own workload is covered"
    got = await _ids(client, proxy, f"{P}/stops")
    st = next(s for s in got["stops"] if s["id"] == stop["id"])
    assert (st["all"], st["agents"]) == (False, [agent["id"]])
    assert bare_proxy


async def test_the_proxy_learns_of_a_stop_by_long_poll(client, admin_token):
    proxy, _ = await _proxy(client, admin_token, Key())
    first = await client.get(f"{P}/stops", headers=proxy)
    etag = first.headers["ETag"]
    r = await client.get(f"{P}/stops", headers={**proxy, "If-None-Match": etag}, params={"wait": 1})
    assert r.status_code == 304
    await _stop(client, admin_token, "all_agents")
    r = await client.get(f"{P}/stops", headers={**proxy, "If-None-Match": etag}, params={"wait": 2})
    assert r.status_code == 200 and any(s["all"] for s in r.json()["stops"])


# ---------------------------------------------------------------------------- acknowledgements and the receipt

async def test_every_point_answers_and_the_receipt_is_sealed(client, admin_token, db_session):
    agent = await _agent(client, admin_token)
    sk, pk = Key(), Key()
    sensor = await _sensor(client, admin_token, sk)
    proxy, preg = await _proxy(client, admin_token, pk)
    stop = await _stop(client, admin_token, "agent", agent["id"])
    org_id = preg["org_id"]
    rows = (await _receipt(client, admin_token, stop["id"]))["acknowledgements"]
    sensor_ids = {a["point_id"] for a in rows if a["point"] == "egress_sensor"}
    proxy_ids = {a["point_id"] for a in rows if a["point"] == "egress_proxy"}

    sid = (await client.post(f"{S}/key", json={"public_key": sk.public}, headers=sensor)).json()["sensor_id"]
    assert sid in sensor_ids and preg["proxy_id"] in proxy_ids

    # signed by another key, or naming another point: refused
    bad = Key().ack(org_id, stop["id"], "egress_sensor", sid)
    r = await client.post(f"{S}/stop-acks", json=bad, headers=sensor)
    assert r.status_code == 422 and r.json()["detail"] == "stop_ack.bad_signature"
    wrong = sk.ack(org_id, stop["id"], "egress_sensor", sid + 1000)
    assert (await client.post(f"{S}/stop-acks", json=wrong, headers=sensor)).json()["detail"] == "stop_ack.bad_point_id"
    future = sk.ack(org_id, stop["id"], "egress_sensor", sid, at=int(time.time()) + 3600)
    assert (await client.post(f"{S}/stop-acks", json=future, headers=sensor)).json()["detail"] == \
        "stop_ack.from_the_future"

    huge = sk.ack(org_id, stop["id"], "egress_sensor", sid, {"workloads": [{"id": i} for i in range(9000)]})
    r = await client.post(f"{S}/stop-acks", json=huge, headers=sensor)
    assert r.status_code == 413 and r.json()["detail"] == "stop_ack.too_large"

    holds = {"workloads": [{"id": 1, "network": "isolated", "processes": "killed"}]}
    r = await client.post(f"{S}/stop-acks", json=sk.ack(org_id, stop["id"], "egress_sensor", sid, holds),
                          headers=sensor)
    assert r.status_code == 200 and r.json()["status"] == "acknowledged", r.text
    # answering twice changes nothing
    r = await client.post(f"{S}/stop-acks", json=sk.ack(org_id, stop["id"], "egress_sensor", sid, holds),
                          headers=sensor)
    assert r.json()["status"] == "acknowledged"

    # every other proxy of the organization (other tests') is expected too: answer for this one, then the rest
    # time out - or, if this was the only one left, the receipt is made at once
    r = await client.post(f"{P}/stop-acks", json=pk.ack(org_id, stop["id"], "egress_proxy", preg["proxy_id"],
                                                        {"refuses": "agents", "agents": [agent["id"]]}),
                          headers=proxy)
    assert r.status_code == 200 and r.json()["status"] == "acknowledged", r.text

    await db_session.execute(update(KillSwitchEvent).where(KillSwitchEvent.id == stop["id"])
                             .values(receipt_due_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
    await db_session.commit()
    await stop_receipt.finalize_due(db_session)
    got = await _receipt(client, admin_token, stop["id"])
    rc = got["receipt"]
    assert rc["type"] == "provenza.stop.receipt" and rc["stop_id"] == stop["id"] and rc["scope"] == "agent"
    assert rc["server"]["agents_suspended"] == [agent["id"]]
    mine = {(p["point"], p["point_id"]): p for p in rc["points"]}
    assert mine[("egress_sensor", sid)]["result"] == "acknowledged"
    assert mine[("egress_sensor", sid)]["statement"]["holds"] == holds
    assert mine[("egress_proxy", preg["proxy_id"])]["result"] == "acknowledged"
    assert {p["result"] for k_, p in mine.items() if k_ not in {("egress_sensor", sid),
                                                               ("egress_proxy", preg["proxy_id"])}} <= \
        {"not_reached", "no_key"}

    sealed = await db_session.get(AIAuditLog, got["audit_id"])
    assert sealed.action == "stop_receipt" and sealed.entity_id == stop["id"] and sealed.metadata_json == rc



async def test_a_late_answer_is_recorded_on_its_own(client, admin_token, db_session):
    pk = Key()
    proxy, preg = await _proxy(client, admin_token, pk)
    agent = await _agent(client, admin_token)
    stop = await _stop(client, admin_token, "agent", agent["id"])
    await db_session.execute(update(KillSwitchEvent).where(KillSwitchEvent.id == stop["id"])
                             .values(receipt_due_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
    await db_session.commit()
    await stop_receipt.finalize_due(db_session)
    rc = (await _receipt(client, admin_token, stop["id"]))["receipt"]
    mine = next(p for p in rc["points"] if p["point"] == "egress_proxy" and p["point_id"] == preg["proxy_id"])
    assert mine["result"] == "not_reached"

    r = await client.post(f"{P}/stop-acks", json=pk.ack(preg["org_id"], stop["id"], "egress_proxy",
                                                        preg["proxy_id"], {"refuses": "agents"}), headers=proxy)
    assert r.status_code == 200 and r.json()["status"] == "late", r.text
    assert (await _receipt(client, admin_token, stop["id"]))["receipt"] == rc
    late = (await db_session.execute(select(AIAuditLog).where(
        AIAuditLog.action == "stop_acknowledged_late", AIAuditLog.entity_id == preg["proxy_id"]))).scalar_one()
    assert late.metadata_json["stop_id"] == stop["id"]


async def test_a_stop_with_nothing_to_wait_for_has_its_receipt_at_once(client, admin_token, db_session):
    # every enforcement point of the organization off: nothing can acknowledge
    from app.models.egress_proxy import EgressProxy
    from app.models.egress_sensor import EgressSensor

    agent = await _agent(client, admin_token)
    await db_session.execute(update(EgressProxy).values(enabled=False))
    await db_session.execute(update(EgressSensor).values(enabled=False))
    await db_session.commit()
    stop = await _stop(client, admin_token, "agent", agent["id"])
    got = await _receipt(client, admin_token, stop["id"])
    assert got["receipt"] is not None and got["receipt"]["points"] == [], got
    assert got["receipt"]["server"]["agents_suspended"] == [agent["id"]]


async def test_unknown_or_old_stops_are_refused(client, admin_token, db_session):
    pk = Key()
    proxy, preg = await _proxy(client, admin_token, pk)
    r = await client.post(f"{P}/stop-acks", json=pk.ack(preg["org_id"], 999999, "egress_proxy", preg["proxy_id"]),
                          headers=proxy)
    assert r.status_code == 404 and r.json()["detail"] == "stop_ack.unknown_stop"
    # a stop made before receipts (no due time) asks for nothing
    agent = await _agent(client, admin_token)
    stop = await _stop(client, admin_token, "agent", agent["id"])
    await db_session.execute(update(KillSwitchEvent).where(KillSwitchEvent.id == stop["id"])
                             .values(receipt_due_at=None))
    await db_session.commit()
    r = await client.post(f"{P}/stop-acks", json=pk.ack(preg["org_id"], stop["id"], "egress_proxy",
                                                        preg["proxy_id"]), headers=proxy)
    assert r.status_code == 404
    assert all(s["id"] != stop["id"] for s in (await _ids(client, proxy, f"{P}/stops"))["stops"])


# ---------------------------------------------------------------------------- approvals

async def test_a_stop_closes_waiting_calls_and_voids_unused_approvals(client, admin_token, approver_token,
                                                                        db_session):
    from tests.test_signed_approvals import TOOL, _check, _gate, _record, _statement

    await _gate(client, admin_token)
    agent = await _agent(client, admin_token, tools=(TOOL,))
    waiting_chk = await _check(client, admin_token, agent, {"amount": 1})
    waiting = await _record(client, admin_token, agent, waiting_chk["check_id"], {"amount": 1})
    approved_chk = await _check(client, admin_token, agent, {"amount": 2})
    approved = await _record(client, admin_token, agent, approved_chk["check_id"], {"amount": 2})
    s = await signer.signer(client, approver_token)
    st = await _statement(client, approver_token, approved["id"])
    from app.core.agent_signing import content_hash

    r = await client.post(f"{A}/actions/{approved['id']}/approve",
                          json={"input_sha256": content_hash({"amount": 2}), "statement": st, "signature": s.sign(st)},
                          headers=auth_headers(approver_token))
    assert r.status_code == 200, r.text
    approval_id = (await db_session.execute(select(AgentActionApproval.id).where(
        AgentActionApproval.action_id == approved["id"]))).scalar_one()

    stop = await _stop(client, admin_token, "agent", agent["id"])
    ev = await db_session.get(KillSwitchEvent, stop["id"])
    await db_session.refresh(ev)
    assert ev.stopped["approvals_closed"] == [waiting["id"]]
    assert ev.stopped["approvals_voided"] == [approval_id]
    closed = (await db_session.execute(select(AgentActionApproval).where(
        AgentActionApproval.action_id == waiting["id"]))).scalar_one()
    assert (closed.decision, closed.reason) == ("expired", "agent stopped")

    # lifted: the agent repeats the approved call - the approval releases nothing now
    from tests.test_kill_switch import _lift

    assert (await _lift(client, admin_token, stop["id"])).status_code == 200
    again = await _check(client, admin_token, agent, {"amount": 2})
    assert again["decision"] == "pending_approval", again


# ---------------------------------------------------------------------------- offline proof

async def test_the_proof_verifies_offline(client, admin_token, db_session, tmp_path):
    import json

    from app.models.egress_proxy import EgressProxy
    from app.models.egress_sensor import EgressSensor
    from tests.test_policy_release import _prepare, _sign

    await db_session.execute(update(EgressProxy).values(enabled=False))
    await db_session.execute(update(EgressSensor).values(enabled=False))
    await db_session.commit()
    agent = await _agent(client, admin_token)
    pk = Key()
    proxy, preg = await _proxy(client, admin_token, pk)
    # the proxy's key in a signed policy
    await signer.signer(client, admin_token)
    draft = await _prepare(client, admin_token)
    assert (await _sign(client, admin_token, draft["id"])).status_code == 200
    stop = await _stop(client, admin_token, "agent", agent["id"])
    r = await client.get(f"{K}/events/{stop['id']}/proof", headers=auth_headers(admin_token))
    assert r.status_code == 409 and r.json()["detail"] == "kill_switch.receipt_not_made"
    r = await client.post(f"{P}/stop-acks", json=pk.ack(preg["org_id"], stop["id"], "egress_proxy", preg["proxy_id"],
                                                        {"refuses": "agents", "agents": [agent["id"]]}),
                          headers=proxy)
    assert r.json()["status"] == "acknowledged", r.text
    got = await _receipt(client, admin_token, stop["id"])
    assert got["receipt"] is not None, "the only point answered: the receipt at once"
    await audit_proofs.checkpoint(db_session, preg["org_id"])
    r = await client.get(f"{K}/events/{stop['id']}/proof", headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    doc = r.json()
    assert doc["format"] == "provenza.stop.proof/1" and doc["release"] is not None

    receipt, cp, fp, anchored = tool.check_stop(doc)
    assert receipt["stop_id"] == stop["id"] and anchored
    path = tmp_path / "stop.json"
    path.write_text(json.dumps(doc))

    class Args:
        file, fingerprint, passkey, require_all = str(path), None, None, False

    assert tool.cmd_stop(Args()) == 0
    Args.require_all = True
    assert tool.cmd_stop(Args()) == 0          # the one point answered

    # an acknowledgement altered after it was sealed
    forged = json.loads(json.dumps(doc))
    payload = json.loads(forged["record"]["record"]["canonical"])
    payload["metadata"]["points"][0]["statement"]["holds"] = {"refuses": "nothing"}
    forged["record"]["record"]["canonical"] = tool.canonical(payload).decode()
    forged["record"]["record"].pop("payload", None)
    with pytest.raises(tool.Fail):
        tool.check_stop(forged)

    # the manifest of the release, changed to list another key: no longer the signed one
    other = json.loads(json.dumps(doc))
    other["release"]["manifest"]["egress_proxies"][str(preg["proxy_id"])]["key_fingerprint"] = "SHA256:" + "A" * 43
    with pytest.raises(tool.Fail):
        tool.check_stop(other)

    # without the signed release: the signatures still verify, the keys are not anchored
    bare = dict(doc, release=None)
    _, _, _, anchored = tool.check_stop(bare)
    assert not anchored
    path.write_text(json.dumps(bare))
    Args.require_all = False
    assert tool.cmd_stop(Args()) == 0


# ---------------------------------------------------------------------------- is it still stopped?

def _nonce():
    return base64.urlsafe_b64encode(secrets.token_bytes(24)).decode().rstrip("=")


class Asked:
    def __init__(self, key, org_id, stop_id, point, point_id):
        self.key, self.org_id, self.stop_id, self.point, self.point_id = key, org_id, stop_id, point, point_id

    def answer(self, check_id, nonce, holds=None, at=None):
        st = {"type": "provenza.stop.attestation", "v": 1, "org_id": self.org_id, "stop_id": self.stop_id,
              "check_id": check_id, "nonce": nonce, "point": self.point, "point_id": self.point_id,
              "attested_at": at or int(time.time()), "holds": holds or {"refuses": "agents"}}
        return {"statement": st, "signature": base64.b64encode(self.key.key.sign(canonical_bytes(st))).decode()}


async def _only_proxy(client, token, db_session):
    """Every other enforcement point off: this proxy is the only one asked."""
    from app.models.egress_proxy import EgressProxy
    from app.models.egress_sensor import EgressSensor

    await db_session.execute(update(EgressProxy).values(enabled=False))
    await db_session.execute(update(EgressSensor).values(enabled=False))
    await db_session.commit()
    pk = Key()
    proxy, preg = await _proxy(client, token, pk)
    return pk, proxy, preg


async def test_is_it_still_stopped_answered_over_the_askers_nonce(client, admin_token, db_session, tmp_path):
    import json

    pk, proxy, preg = await _only_proxy(client, admin_token, db_session)
    agent = await _agent(client, admin_token)
    stop = await _stop(client, admin_token, "agent", agent["id"])
    me = Asked(pk, preg["org_id"], stop["id"], "egress_proxy", preg["proxy_id"])
    h = auth_headers(admin_token)

    r = await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": "short"}, headers=h)
    assert r.status_code == 422
    r = await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": "not base64url!" + "x" * 20}, headers=h)
    assert r.status_code == 422 and r.json()["detail"] == "stop_check.bad_nonce"
    nonce = _nonce()
    r = await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": nonce}, headers=h)
    assert r.status_code == 201, r.text
    check = r.json()
    assert [p["point_id"] for p in check["points"]] == [preg["proxy_id"]] and not check["points"][0]["answered"]
    r = await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": _nonce()}, headers=h)
    assert r.status_code == 409 and r.json()["detail"] == "stop_check.open"

    # the proxy is told, with the nonce
    told = next(s for s in (await _ids(client, proxy, f"{P}/stops"))["stops"] if s["id"] == stop["id"])
    assert told["check"] == {"id": check["id"], "nonce": nonce}

    async def send(body):
        return await client.post(f"{P}/stop-attestations", json=body, headers=proxy)

    r = await send(me.answer(check["id"], _nonce()))
    assert r.status_code == 422 and r.json()["detail"] == "stop_check.wrong_nonce"
    stranger = Asked(Key(), preg["org_id"], stop["id"], "egress_proxy", preg["proxy_id"])
    r = await send(stranger.answer(check["id"], nonce))
    assert r.status_code == 422 and r.json()["detail"] == "stop_check.bad_signature"
    r = await send(me.answer(check["id"], nonce, at=int(time.time()) + 3600))
    assert r.json()["detail"] == "stop_check.from_the_future"
    r = await send(me.answer(check["id"], nonce, {"refuses": "agents", "agents": [agent["id"]]}))
    assert r.status_code == 200 and r.json()["status"] == "answered", r.text

    # the only point answered: the result at once, sealed
    got = (await client.get(f"{K}/events/{stop['id']}/checks/{check['id']}", headers=h)).json()
    res = got["result"]
    assert res["type"] == "provenza.stop.check" and res["nonce"] == nonce
    assert [p["result"] for p in res["points"]] == ["answered"]
    sealed = await db_session.get(AIAuditLog, got["audit_id"])
    assert sealed.action == "stop_checked" and sealed.metadata_json == res
    r = await send(me.answer(check["id"], nonce))
    assert r.status_code == 409 and r.json()["detail"] == "stop_check.closed"

    # offline: the answers prove freshness against the nonce, before and after a checkpoint
    doc = (await client.get(f"{K}/events/{stop['id']}/checks/{check['id']}/proof", headers=h)).json()
    assert doc["format"] == "provenza.stop.check/1"
    unsealed = dict(doc, record=None)        # before a checkpoint covers it, the answers verify all the same
    result, anchored, sealed_ = tool.check_stop_check(unsealed, nonce)
    assert result["check_id"] == check["id"] and sealed_ is None and not anchored
    with pytest.raises(tool.Fail):
        tool.check_stop_check(doc, _nonce())                 # not an answer to my question
    forged = json.loads(json.dumps(doc))
    forged["result"]["points"][0]["statement"]["holds"] = {"refuses": "nothing"}
    with pytest.raises(tool.Fail):
        tool.check_stop_check(forged, nonce)
    await audit_proofs.checkpoint(db_session, preg["org_id"])
    doc = (await client.get(f"{K}/events/{stop['id']}/checks/{check['id']}/proof", headers=h)).json()
    _, _, sealed_ = tool.check_stop_check(doc, nonce)
    assert sealed_ is not None
    path = tmp_path / "check.json"
    path.write_text(json.dumps(doc))
    assert tool.main(["stop-check", str(path), f"--nonce={nonce}", "--require-all"]) == 0
    assert tool.main(["stop-check", str(path), f"--nonce={_nonce()}"]) == 1
    # a nonce is used once per stop
    r = await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": nonce}, headers=h)
    assert r.status_code == 409 and r.json()["detail"] == "stop_check.nonce_used"

    from tests.test_kill_switch import _lift

    assert (await _lift(client, admin_token, stop["id"])).status_code == 200
    r = await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": _nonce()}, headers=h)
    assert r.status_code == 409 and r.json()["detail"] == "stop_check.lifted"


async def test_a_point_that_does_not_answer_is_not_proven_either_way(client, admin_token, db_session):
    from app.models.kill_switch import StopCheck

    pk, proxy, preg = await _only_proxy(client, admin_token, db_session)
    agent = await _agent(client, admin_token)
    stop = await _stop(client, admin_token, "agent", agent["id"])
    nonce = _nonce()
    r = await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": nonce}, headers=auth_headers(admin_token))
    check = r.json()
    await db_session.execute(update(StopCheck).where(StopCheck.id == check["id"])
                             .values(due_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
    await db_session.commit()
    await stop_receipt.finalize_due(db_session)
    got = (await client.get(f"{K}/events/{stop['id']}/checks/{check['id']}", headers=auth_headers(admin_token))).json()
    assert [p["result"] for p in got["result"]["points"]] == ["no_answer"]
    doc = (await client.get(f"{K}/events/{stop['id']}/checks/{check['id']}/proof",
                            headers=auth_headers(admin_token))).json()
    result, _, _ = tool.check_stop_check(doc, nonce)
    assert result["points"][0]["result"] == "no_answer"


async def test_the_incident_bundle_carries_the_agents_stops(client, admin_token, db_session):
    from tests.test_incident_bundle import _bundle, _story

    agent, incident_id = await _story(client, admin_token, db_session)
    pk, proxy, preg = await _only_proxy(client, admin_token, db_session)
    stop = await _stop(client, admin_token, "agent", agent["id"])
    r = await client.post(f"{P}/stop-acks", json=pk.ack(preg["org_id"], stop["id"], "egress_proxy", preg["proxy_id"],
                                                        {"refuses": "agents", "agents": [agent["id"]]}),
                          headers=proxy)
    assert r.json()["status"] == "acknowledged", r.text
    nonce = _nonce()
    check = (await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": nonce},
                               headers=auth_headers(admin_token))).json()
    me = Asked(pk, preg["org_id"], stop["id"], "egress_proxy", preg["proxy_id"])
    assert (await client.post(f"{P}/stop-attestations", json=me.answer(check["id"], nonce),
                              headers=proxy)).status_code == 200
    await audit_proofs.checkpoint(db_session, preg["org_id"])

    doc = await _bundle(client, admin_token, incident_id)
    mine = [s for s in doc["stops"] if s["stop_id"] == stop["id"]]
    assert len(mine) == 1 and mine[0]["receipt"] and len(mine[0]["checks"]) == 1
    lines, events, gaps, keys = tool.check_incident(doc)
    texts = [t for _, _, t in events]
    assert any(t.startswith(f"STOP #{stop['id']}") and "1 of 1 enforcement point(s) acknowledged" in t for t in texts)
    assert any(f"stop #{stop['id']} acknowledged by egress proxy" in t for t in texts)
    assert any(f"stop #{stop['id']} checked by user" in t and "1 of 1 point(s) still held it" in t for t in texts)
    # no signed policy in force: the keys are not anchored - named, not hidden
    assert any("not anchored" in g for g in gaps)

    import copy

    d = copy.deepcopy(doc)
    s = next(x for x in d["stops"] if x["stop_id"] == stop["id"])
    s["checks"][0]["result"]["points"][0]["statement"]["holds"] = {"refuses": "nothing"}
    with pytest.raises(tool.Fail):
        tool.check_incident(d)
