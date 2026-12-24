# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Everything the audit key signs goes through app/services/audit_signer.py:
with a key whose private half is not in the database at all - as with a KMS -
checkpoints, a key handover, Agent Manifests, their revocations and TRACE
records are all still signed, and verify.
"""

import base64
import re
from pathlib import Path

import cbor2
import pytest
from agent_manifest import _signing, verify_cose_manifest
from agent_manifest._cose import sign_manifest_cose
from agent_manifest._revocation import SignedRevocationRecord, verify_revocation_signature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.core import agent_signing as sig
from app.core.crypto import decrypt_secret
from app.models.audit_log import AuditSigningKey
from app.services import agent_manifest, audit_keys, audit_proofs, audit_signer
from tests.conftest import auth_headers
from tests.test_audit_key_rotation import _propose, _seed, admin2_token, no_notice  # noqa: F401
from tests.test_kill_switch import _stop
from tests.test_mcp_gateway import _ready, fake  # noqa: F401
from tests.test_pvp_receipts import _act, _agent, tool

APP = Path(__file__).resolve().parents[1] / "app"


@pytest.fixture
def outside(monkeypatch):
    """Audit keys held elsewhere: the database has only the public halves."""
    held, asked = {}, []

    def create(org_id):
        priv, pub = sig.generate_keypair()
        seed, pq_pub = sig.generate_pq_keypair()
        held[pub] = (Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv)),
                     sig._mldsa().MLDSA65PrivateKey.from_seed_bytes(base64.b64decode(seed)))
        return AuditSigningKey(org_id=org_id, algorithm=sig.scheme_of(pq_pub), public_key=pub, pq_public_key=pq_pub,
                               private_key_enc="held outside", fingerprint=sig.key_fingerprint(pub, pq_pub))

    async def ed25519(key, data):
        asked.append(("ed25519", key.fingerprint))
        return held[key.public_key][0].sign(data)

    async def mldsa65(key, data):
        asked.append(("ml-dsa-65", key.fingerprint))
        return held[key.public_key][1].sign(data)

    monkeypatch.setattr(audit_signer, "create", create)
    monkeypatch.setattr(audit_signer, "sign_ed25519", ed25519)
    monkeypatch.setattr(audit_signer, "sign_mldsa65", mldsa65)
    return asked


@pytest.mark.asyncio
async def test_checkpoints_and_a_handover(outside, client, db_session, org_and_users, admin_token,
                                          admin2_token, no_notice):  # noqa: F811
    org_id = org_and_users["org"].id
    await _seed(db_session, org_id)
    rid, new_fp, old_fp = await _propose(client, admin_token)
    r = await client.post(f"/api/v1/audit-logs/keys/rotations/{rid}/approve", json={"fingerprint": new_fp},
                          headers=auth_headers(admin2_token))
    assert r.status_code == 200, r.text
    r = await client.post(f"/api/v1/audit-logs/keys/rotations/{rid}/complete", headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    tool.check_handover(r.json(), org_id)
    rep = await audit_proofs.verify_chain(db_session, org_id)
    assert rep["ok"] is True, rep["problems"]
    assert (await audit_keys.status(db_session, org_id))["current"]["fingerprint"] == new_fp
    assert {fp for _, fp in outside} == {old_fp, new_fp}


@pytest.mark.asyncio
async def test_a_manifest_its_revocation_and_a_trace_record(outside, client, admin_token, fake):  # noqa: F811
    _, agent = await _ready(client, admin_token, fake)
    body = (await client.get(f"/api/v1/agents/{agent['id']}/manifest", headers=auth_headers(admin_token))).json()
    v = verify_cose_manifest(base64.b64decode(body["envelope"]), body["trusted_keys"])
    assert v.verified and len(v.signatures) == 2

    actor = await _agent(client, admin_token)
    action_id = await _act(client, admin_token, actor)
    r = await client.get(f"/api/v1/pvp/receipts/{action_id}/trace", headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    assert r.json()["pq_signature"]
    tool.check_trace(r.json(), tool.Trust())

    await _stop(client, admin_token, "agent", agent["id"])
    rec = (await client.get("/api/v1/agent-manifests/revocation-status",
                            params={"manifest_id": body["manifest_id"]})).json()
    raw = [base64.urlsafe_b64decode(k + "=" * (-len(k) % 4)) for k in body["trusted_keys"].values()]
    verify_revocation_signature(SignedRevocationRecord.model_validate(rec), next(k for k in raw if len(k) == 32))
    assert {a for a, _ in outside} == {"ed25519", "ml-dsa-65"}


@pytest.mark.asyncio
@pytest.mark.parametrize("hybrid", [True, False])
async def test_the_envelope_is_the_one_the_sdk_makes(client, admin_token, db_session, org_and_users, fake,  # noqa: F811
                                                     hybrid):
    _, agent = await _ready(client, admin_token, fake)
    doc = (await client.get(f"/api/v1/agents/{agent['id']}/manifest", headers=auth_headers(admin_token))
           ).json()["manifest"]
    key = await audit_proofs.new_key(db_session, org_and_users["org"].id)
    priv = Ed25519PrivateKey.from_private_bytes(base64.b64decode(decrypt_secret(key.private_key_enc)))
    pair = _signing.Ed25519KeyPair(private_key=priv, public_key=priv.public_key())
    if hybrid:
        pair = _signing.HybridKeyPair(ed25519=pair, ml_dsa65=_signing.MlDsa65KeyPair(
            private_key_bytes=base64.b64decode(decrypt_secret(key.pq_seed_enc)),
            public_key_bytes=base64.b64decode(key.pq_public_key)))
    else:
        key.pq_public_key = key.pq_seed_enc = None
    ours, theirs = await agent_manifest._envelope(doc, key), sign_manifest_cose(doc, pair)
    assert verify_cose_manifest(ours, agent_manifest.trusted_keys_of(key)).verified
    if not hybrid:
        assert ours == theirs      # Ed25519 is deterministic
        return
    # ML-DSA-65 signatures are randomized: everything but that signature is equal, to the byte
    pq = [cbor2.loads(e).value[3][1][2] for e in (ours, theirs)]
    assert len(pq[0]) == len(pq[1]) == 3309
    assert ours.replace(pq[0], b"") == theirs.replace(pq[1], b"")


def test_nothing_else_reads_the_audit_key_s_private_half():
    """private_key_enc is also the permit key's column (app/pvp/permits.py); pq_seed_enc is the audit key's alone."""
    def users(name):
        return {str(p.relative_to(APP)) for p in APP.rglob("*.py")
                if re.search(rf"(?<![A-Za-z_]){name}\b", p.read_text(encoding="utf-8"))}

    assert users("pq_seed_enc") == {"models/audit_log.py", "services/audit_signer.py"}
    assert users("private_key_enc") == {"models/audit_log.py", "models/agent_action.py", "pvp/permits.py",
                                        "services/audit_signer.py"}
