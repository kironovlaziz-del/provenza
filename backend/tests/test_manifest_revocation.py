# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Revoking Agent Manifests (app/services/manifest_revocation.py): a stopped,
quarantined, suspended or retired agent keeps no manifest that verifies -
checked with the agent-manifest SDK's own revocation stores - a replaced
manifest is revoked, and the list is proven complete offline by
tools/provenza_audit.py revocations.
"""

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest
from agent_manifest import OverallResult, VerificationContext, verify_manifest
from agent_manifest._revocation import FileCRL, SignedRevocationRecord, verify_revocation_signature
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError

from app.models.agent import Agent
from app.models.agent_manifest import AgentManifestRecord, AgentManifestRevocation
from app.models.audit_log import AIAuditLog
from app.services import audit_proofs, manifest_revocation
from tests.conftest import auth_headers
from tests.test_kill_switch import _agent, _lift, _stop

pytestmark = pytest.mark.asyncio

A = "/api/v1/agents"
M = "/api/v1/agent-manifests"
TOOL = Path(__file__).resolve().parents[2] / "tools" / "provenza_audit.py"


async def _manifest(client, token, agent_id):
    r = await client.get(f"{A}/{agent_id}/manifest", headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _status(client, manifest_id):
    return await client.get(f"{M}/revocation-status", params={"manifest_id": manifest_id})  # no sign-in


def _ed_key(body) -> bytes:
    """The raw Ed25519 public key among the manifest's signing keys."""
    for b64 in body["trusted_keys"].values():
        raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
        if len(raw) == 32:
            return raw
    raise AssertionError("no Ed25519 key")


def _crl(tmp_path, records, key: bytes) -> FileCRL:
    path = tmp_path / "crl.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in records))
    return FileCRL(path, trusted_signer_key=key)


def _verdict(body, store):
    envelope = base64.b64decode(body["envelope"])
    return verify_manifest(envelope, VerificationContext(trusted_keys=body["trusted_keys"]), store).result


async def test_a_stopped_agent_keeps_no_manifest_that_verifies(client, admin_token, db_session, tmp_path):
    a = await _agent(client, admin_token)
    body = await _manifest(client, admin_token, a["id"])
    mid = body["manifest_id"]
    assert body["revocation"] is None
    assert (await _status(client, mid)).status_code == 404
    key = _ed_key(body)
    assert _verdict(body, _crl(tmp_path, [], key)) == OverallResult.INCOMPLETE

    ev = (await _stop(client, admin_token, "agent", a["id"])).json()

    # anyone holding the manifest learns it was revoked, signed as the SDK checks it
    r = await _status(client, mid)
    assert r.status_code == 200, r.text
    rec = r.json()
    assert rec["manifest_id"] == mid and rec["reason"] == "POLICY_VIOLATION"
    assert rec["revoked_by"] == body["manifest"]["issuer"]
    verify_revocation_signature(SignedRevocationRecord.model_validate(rec), key)
    # the SDK's own revocation store and verification engine: REVOKED
    assert _verdict(body, _crl(tmp_path, [rec], key)) == OverallResult.REVOKED

    # the stopped agent's manifest is still served - revoked - and no new one is issued
    again = await _manifest(client, admin_token, a["id"])
    assert again["manifest_id"] == mid and again["revocation"] == rec

    # sealed in the audit log, in the same transaction as the stop
    log = (await db_session.execute(select(AIAuditLog).where(
        AIAuditLog.entity_type == "agent_manifest_revocation").order_by(AIAuditLog.seq))).scalars().all()
    assert [x.metadata_json["manifest_id"] for x in log] == [mid]
    stop = (await db_session.execute(select(AIAuditLog).where(
        AIAuditLog.entity_type == "kill_switch", AIAuditLog.action == "engaged"))).scalars().one()
    assert log[0].seq == stop.seq - 1

    # lifted: the next request issues a new manifest naming the revoked one
    assert (await _lift(client, admin_token, ev["id"])).status_code == 200
    fresh = await _manifest(client, admin_token, a["id"])
    assert fresh["manifest_id"] != mid and fresh["manifest"]["previous_manifest_id"] == mid
    assert fresh["revocation"] is None and (await _status(client, fresh["manifest_id"])).status_code == 404
    assert _verdict(fresh, _crl(tmp_path, [rec], key)) == OverallResult.INCOMPLETE


async def test_each_way_an_agent_stops_has_its_reason(client, admin_token, db_session):
    h = auth_headers(admin_token)
    suspended, retired, quarantined = [await _agent(client, admin_token) for _ in range(3)]
    ids = {}
    for a in (suspended, retired, quarantined):
        ids[a["id"]] = (await _manifest(client, admin_token, a["id"]))["manifest_id"]

    assert (await client.put(f"{A}/{suspended['id']}", headers=h, json={"status": "suspended"})).status_code == 200
    assert (await client.put(f"{A}/{retired['id']}", headers=h, json={"status": "retired"})).status_code == 200
    # quarantined as containment does it: the status changes and its audit record follows
    agent = await db_session.get(Agent, quarantined["id"])
    agent.status = "quarantined"
    from app.services.audit_service import AuditService

    await AuditService(db_session).log(agent.org_id, None, "agent", agent.id, "quarantined", {})

    got = {r.agent_id: r.reason for r in (await db_session.execute(select(AgentManifestRevocation))).scalars()}
    assert got == {suspended["id"]: "OTHER", retired["id"]: "AGENT_DECOMMISSION",
                   quarantined["id"]: "POLICY_VIOLATION"}

    # a retired agent never gets another manifest; one never issued is refused
    assert (await _manifest(client, admin_token, retired["id"]))["manifest_id"] == ids[retired["id"]]
    never = await _agent(client, admin_token)
    assert (await client.put(f"{A}/{never['id']}", headers=h, json={"status": "suspended"})).status_code == 200
    r = await client.get(f"{A}/{never['id']}/manifest", headers=h)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "agent_manifest.agent_not_active"


async def test_a_replaced_manifest_is_revoked(client, admin_token, db_session):
    a = await _agent(client, admin_token)
    first = await _manifest(client, admin_token, a["id"])
    # the agent's approval requirement changes what the manifest binds
    rec = (await db_session.execute(select(AgentManifestRecord).where(
        AgentManifestRecord.manifest_id == first["manifest_id"]))).scalar_one()
    await db_session.execute(update(AgentManifestRecord).where(AgentManifestRecord.id == rec.id)
                             .values(content_hash="0" * 64))
    await db_session.commit()
    second = await _manifest(client, admin_token, a["id"])
    assert second["manifest"]["previous_manifest_id"] == first["manifest_id"]
    r = (await _status(client, first["manifest_id"])).json()
    assert r["reason"] == "ARTIFACT_CHANGE"
    assert (await _status(client, second["manifest_id"])).status_code == 404


async def test_the_sweep_revokes_what_no_audit_record_did(client, admin_token, db_session):
    a = await _agent(client, admin_token)
    mid = (await _manifest(client, admin_token, a["id"]))["manifest_id"]
    # a status change committed behind the service's back (or before revocation existed)
    await db_session.execute(text("UPDATE agents SET status = 'suspended' WHERE id = :i"), {"i": a["id"]})
    await db_session.commit()
    assert (await _status(client, mid)).status_code == 404
    assert await manifest_revocation.sweep(db_session) == 1
    assert (await _status(client, mid)).json()["reason"] == "OTHER"
    assert await manifest_revocation.sweep(db_session) == 0  # nothing twice


async def test_the_list_is_append_only(client, admin_token, db_session):
    a = await _agent(client, admin_token)
    await _manifest(client, admin_token, a["id"])
    await _stop(client, admin_token, "agent", a["id"])
    assert len((await db_session.execute(select(AgentManifestRevocation))).scalars().all()) == 1
    for sql in ("UPDATE agent_manifest_revocations SET reason = 'OTHER'", "DELETE FROM agent_manifest_revocations"):
        with pytest.raises(DBAPIError, match="append-only"):
            async with db_session.begin_nested():
                await db_session.execute(text(sql))


async def test_the_list_proves_itself_offline(client, admin_token, approver_token, db_session, tmp_path):
    h = auth_headers(admin_token)
    agents = [await _agent(client, admin_token) for _ in range(3)]
    bodies = [await _manifest(client, admin_token, a["id"]) for a in agents]
    for a in agents:
        await _stop(client, admin_token, "agent", a["id"])

    # the JSON lines a FileCRL loads, for the roles that read manifests only
    assert (await client.get(f"{M}/revocations.jsonl")).status_code in (401, 403)
    r = await client.get(f"{M}/revocations.jsonl", headers=auth_headers(approver_token))
    assert r.status_code == 200
    lines = [json.loads(x) for x in r.text.splitlines()]
    assert [x["manifest_id"] for x in lines] == [b["manifest_id"] for b in bodies]
    crl = _crl(tmp_path, lines, _ed_key(bodies[0]))
    assert all(_verdict(b, crl) == OverallResult.REVOKED for b in bodies)

    inv = (await client.get(f"{M}/revocations", headers=h)).json()
    path = tmp_path / "revocations.json"
    out = tmp_path / "out.jsonl"
    fp = inv["key"]["fingerprint"]

    def run(doc, *extra):
        path.write_text(json.dumps(doc))
        return subprocess.run([sys.executable, str(TOOL), "revocations", str(path), "--fingerprint", fp, *extra],
                              capture_output=True, text=True)

    ok = run(inv, "--crl", str(out))
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "VERIFIED  3 Agent Manifest revocation(s)" in ok.stdout
    assert [json.loads(x) for x in out.read_text().splitlines()] == lines

    # one removed from the middle, one altered, one renumbered: each refused
    gone = {**inv, "revocations": [inv["revocations"][0], inv["revocations"][2]]}
    assert "missing or repeated" in run(gone).stdout
    renum = json.loads(json.dumps(gone))
    renum["revocations"][1]["seq"] = 2
    assert "was removed" in run(renum).stdout
    altered = json.loads(json.dumps(inv))
    altered["revocations"][1]["record"]["reason"] = "OTHER"
    assert "altered" in run(altered).stdout
    # a key nobody named and that signed no checkpoint is not taken on its word
    assert run(inv, "--fingerprint", "SHA256:x").returncode == 0  # still the checkpoints' key
    stranger = json.loads(json.dumps(inv))
    stranger["key"]["fingerprint"] = "SHA256:other"
    assert run(stranger).returncode == 1


async def test_after_a_key_change_the_list_is_signed_by_the_new_key(client, admin_token, db_session, tmp_path):
    a = await _agent(client, admin_token)
    body = await _manifest(client, admin_token, a["id"])
    await _stop(client, admin_token, "agent", a["id"])
    row = (await db_session.execute(select(AgentManifestRevocation))).scalars().one()
    new = await audit_proofs.new_key(db_session, row.org_id)
    rec = await manifest_revocation.record(row, new)
    assert rec["revocation_signature"] != row.signature
    raw = base64.b64decode(new.public_key)
    verify_revocation_signature(SignedRevocationRecord.model_validate(rec), raw)
    assert _verdict(body, _crl(tmp_path, [rec], raw)) == OverallResult.REVOKED


async def test_the_status_endpoint_takes_only_a_manifest_id(client):
    assert (await client.get(f"{M}/revocation-status", params={"manifest_id": "x' or 1=1"})).status_code == 422
    r = await client.get(f"{M}/revocation-status", params={"manifest_id": "0193a6f2-0000-7000-8000-000000000000"})
    assert r.status_code == 404 and r.json()["detail"] == "agent_manifest.not_revoked"


async def test_real_paths_revoke_at_once(client, admin_token, db_session, org_and_users):
    """Quarantine by containment, and an agent disarmed because its owner is
    gone: revoked in the same transaction as their audit record, no sweep."""
    from sqlalchemy import update as _update

    from tests.test_behavior_monitor import _agent as _bh_agent
    from tests.test_containment import _probe
    from tests.test_ownerless_agents import _call

    probing = await _bh_agent(client, admin_token)
    mid = (await _manifest(client, admin_token, probing["id"]))["manifest_id"]
    await _probe(client, admin_token, probing, 3)
    assert (await db_session.get(Agent, probing["id"])).status == "quarantined"
    assert (await _status(client, mid)).json()["reason"] == "POLICY_VIOLATION"

    r = await client.post(f"{A}/register", json={
        "name": "own-x", "agent_type": "custom", "capabilities": [], "allowed_tools": [],
        "allowed_models": [], "max_delegation_depth": 1}, headers=auth_headers(admin_token))
    ownerless = r.json()
    mid2 = (await _manifest(client, admin_token, ownerless["id"]))["manifest_id"]
    await db_session.execute(_update(Agent).where(Agent.id == ownerless["id"]).values(owner_user_id=None))
    await db_session.commit()
    assert (await _call(client, ownerless)).status_code == 403
    assert (await _status(client, mid2)).json()["reason"] == "OTHER"


async def test_the_sweep_revokes_a_manifest_replaced_before_revocation_existed(client, admin_token, db_session):
    a = await _agent(client, admin_token)
    first = await _manifest(client, admin_token, a["id"])
    rec = (await db_session.execute(select(AgentManifestRecord).where(
        AgentManifestRecord.manifest_id == first["manifest_id"]))).scalar_one()
    # a successor issued by an older Provenza, which revoked nothing
    later = AgentManifestRecord(
        manifest_id="0193a6f2-1111-7000-8000-000000000001", org_id=rec.org_id, agent_id=rec.agent_id,
        previous_manifest_id=rec.manifest_id, content_hash=rec.content_hash, payload=rec.payload,
        envelope=rec.envelope, key_fingerprint=rec.key_fingerprint, issued_at=rec.issued_at,
        expires_at=rec.expires_at)
    db_session.add(later)
    await db_session.commit()
    assert await manifest_revocation.sweep(db_session) == 1
    assert (await _status(client, first["manifest_id"])).json()["reason"] == "SCHEDULED_ROTATION"
    assert (await _status(client, later.manifest_id)).status_code == 404


async def test_a_failed_revocation_never_holds_back_the_stop(client, admin_token, db_session, monkeypatch):
    a = await _agent(client, admin_token)
    mid = (await _manifest(client, admin_token, a["id"]))["manifest_id"]

    def broken(*_a, **_k):
        raise RuntimeError("signing failed")

    monkeypatch.setattr(manifest_revocation, "_sign", broken)
    r = await _stop(client, admin_token, "agent", a["id"])
    assert r.status_code == 201, r.text                       # the stop went through
    assert (await db_session.get(Agent, a["id"])).status == "suspended"
    assert (await _status(client, mid)).status_code == 404
    monkeypatch.undo()
    assert await manifest_revocation.sweep(db_session) == 1     # a minute later
    assert (await _status(client, mid)).json()["reason"] == "POLICY_VIOLATION"
