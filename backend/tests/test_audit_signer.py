# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The audit key, held here or outside the server (app/services/audit_signer.py).
With a key held outside - as in a KMS - it signs the log and certifies a
documents key; Agent Manifests, their revocations and TRACE records are signed
by that one, verify from the audit key, and a stop never waits for the KMS.
"""

import asyncio
import base64
import copy
import dataclasses
import re
import shutil
from pathlib import Path

import cbor2
import pytest
from agent_manifest import _signing, verify_cose_manifest
from agent_manifest._cose import sign_manifest_cose
from agent_manifest._revocation import SignedRevocationRecord, verify_revocation_signature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select

from app.core import agent_signing as sig
from app.core import modules
from app.core.crypto import decrypt_secret
from app.models.agent import Agent
from app.models.audit_log import AuditSigningKey
from app.services import agent_manifest, audit_keys, audit_proofs, audit_signer
from tests.conftest import auth_headers
from tests.test_audit_key_rotation import _seed, admin2_token, no_notice  # noqa: F401
from tests.test_kill_switch import _stop
from tests.test_mcp_gateway import _ready, fake  # noqa: F401
from tests.test_pvp_receipts import _act, _agent, tool

KEYS = "/api/v1/audit-logs/keys"
APP = Path(__file__).resolve().parents[1] / "app"


class Kms:
    """Holds keys as a KMS does: signs, never gives one out, and may be down."""

    def __init__(self):
        self.keys, self.asked, self.fail = {}, [], None

    def make(self, hybrid=True):
        priv, pub = sig.generate_keypair()
        seed, pq_pub = sig.generate_pq_keypair()
        ref = f"key-{len(self.keys) + 1}"
        self.keys[ref] = (Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv)),
                          sig._mldsa().MLDSA65PrivateKey.from_seed_bytes(base64.b64decode(seed)))
        return audit_signer.OutsideKey("kms", ref, pub, pq_pub if hybrid else None)

    async def _sign(self, algorithm, ref, data):
        self.asked.append((algorithm, ref, len(data)))
        if self.fail == "down":
            raise ConnectionError("unreachable")
        if self.fail == "hangs":
            await asyncio.sleep(60)
        if self.fail == "wrong key":
            ref = next(r for r in self.keys if r != ref)
        return self.keys[ref][algorithm == "mldsa65"].sign(data)

    async def sign_ed25519(self, ref, data):
        return await self._sign("ed25519", ref, data)

    async def sign_mldsa65(self, ref, data):
        return await self._sign("mldsa65", ref, data)


@pytest.fixture
def kms(monkeypatch):
    held = Kms()
    monkeypatch.setattr(modules, "audit_signer", lambda name: {"kms": held}[name])
    return held


@pytest.fixture
async def outside(kms, client, db_session, org_and_users, admin_token, admin2_token, no_notice):  # noqa: F811
    """The organization's audit key moved to the KMS, through the usual change."""
    org = org_and_users["org"].id
    await _seed(db_session, org)
    await _move(client, db_session, org_and_users, admin_token, admin2_token, kms.make())
    return kms


async def _move(client, db, org_and_users, t1, t2, key):
    rot = await audit_keys.propose(db, org_and_users["org"].id, org_and_users["admin"].id, "to the KMS", outside=key)
    fp = sig.key_fingerprint(key.public_key, key.pq_public_key) if key else (
        await db.get(AuditSigningKey, rot.new_key_id)).fingerprint
    r = await client.post(f"{KEYS}/rotations/{rot.id}/approve", json={"fingerprint": fp}, headers=auth_headers(t2))
    assert r.status_code == 200, r.text
    r = await client.post(f"{KEYS}/rotations/{rot.id}/complete", headers=auth_headers(t1))
    assert r.status_code == 200, r.text
    tool.check_handover(r.json(), org_and_users["org"].id)
    return fp


async def _status(client, token):
    return (await client.get(KEYS, headers=auth_headers(token))).json()


async def _manifest(client, token, agent):
    r = await client.get(f"/api/v1/agents/{agent['id']}/manifest", headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _revocations(client, token):
    r = await client.get("/api/v1/agent-manifests/revocations", headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


@pytest.mark.asyncio
async def test_an_outside_key_signs_the_log_and_certifies_the_documents_key(outside, client, db_session, org_and_users,
                                                                            admin_token):
    org = org_and_users["org"].id
    st = await _status(client, admin_token)
    audit_fp, documents = st["current"]["fingerprint"], st["documents_key"]
    assert st["current"]["held_by"] == "kms"
    row = (await db_session.execute(select(AuditSigningKey).where(AuditSigningKey.fingerprint == audit_fp))).scalar_one()
    assert row.private_key_enc is None and row.pq_seed_enc is None
    assert tool.check_documents_key(documents, org) == audit_fp != documents["fingerprint"]
    rep = await audit_proofs.verify_chain(db_session, org)
    assert rep["ok"] is True, rep["problems"]
    assert (await audit_proofs.latest_checkpoint(db_session, org)).key_fingerprint == audit_fp
    # AWS KMS takes at most 4096 bytes: nothing the outside key signs comes near
    assert max(size for _, _, size in outside.asked) < 2048


@pytest.mark.asyncio
async def test_manifests_revocations_and_traces_verify_from_the_outside_key(outside, client, db_session, org_and_users,
                                                                            admin_token, fake):  # noqa: F811
    st = await _status(client, admin_token)
    audit_fp, documents_fp = st["current"]["fingerprint"], st["documents_key"]["fingerprint"]
    _, agent = await _ready(client, admin_token, fake)
    body = await _manifest(client, admin_token, agent)
    assert body["key_fingerprint"] == documents_fp
    v = verify_cose_manifest(base64.b64decode(body["envelope"]), body["trusted_keys"])
    assert v.verified and len(v.signatures) == 2
    assert body["key_certificate"]["key_fingerprint"] == audit_fp

    actor = await _agent(client, admin_token)
    action_id = await _act(client, admin_token, actor)
    trace = (await client.get(f"/api/v1/pvp/receipts/{action_id}/trace", headers=auth_headers(admin_token))).json()
    # pinning the audit key is enough: it certified the key that signed the record
    assert tool.check_trace(trace, tool.Trust([audit_fp]))[1] == documents_fp
    with pytest.raises(tool.TrustFail):
        tool.check_trace(trace, tool.Trust(["SHA256:" + "A" * 43]))
    bare = copy.deepcopy(trace)
    del bare["key"]["certificate"]
    with pytest.raises(tool.TrustFail):
        tool.check_trace(bare, tool.Trust([audit_fp]))

    await _stop(client, admin_token, "agent", agent["id"])
    await audit_proofs.checkpoint(db_session, org_and_users["org"].id)
    rec = (await client.get("/api/v1/agent-manifests/revocation-status",
                            params={"manifest_id": body["manifest_id"]})).json()
    raw = [base64.urlsafe_b64decode(k + "=" * (-len(k) % 4)) for k in body["trusted_keys"].values()]
    verify_revocation_signature(SignedRevocationRecord.model_validate(rec), next(k for k in raw if len(k) == 32))
    inv = await _revocations(client, admin_token)
    assert len(tool.check_revocations(inv, tool.Trust([audit_fp]))[0]) == 1
    del inv["key"]["certificate"]
    with pytest.raises(tool.Fail, match="signed none of the checkpoints"):
        tool.check_revocations(inv, tool.Trust([audit_fp]))


@pytest.mark.asyncio
async def test_a_certificate_is_for_one_key_and_one_organization(outside, client, org_and_users, admin_token):
    org = org_and_users["org"].id
    good = (await _status(client, admin_token))["documents_key"]
    pub, pq = sig.generate_keypair()[1], sig.generate_pq_keypair()[1]

    def bad(change):
        key = copy.deepcopy(good)
        change(key)
        with pytest.raises(tool.Fail):
            tool.check_documents_key(key, org)

    bad(lambda k: k.update(public_key=pub, pq_public_key=pq))                       # another key
    bad(lambda k: k.update(pq_public_key=None))                                     # half of it
    bad(lambda k: k["certificate"].update(public_key=pub, key_fingerprint=sig.key_fingerprint(
        pub, k["certificate"]["pq_public_key"])))                                   # another audit key
    bad(lambda k: k["certificate"].update(pq_signature=None))                       # one signature of two
    bad(lambda k: k["certificate"].update(signature=k["certificate"]["signature"][::-1]))
    with pytest.raises(tool.Fail, match="another organization"):
        tool.check_documents_key(good, org + 1)


@pytest.mark.asyncio
@pytest.mark.parametrize("fail", ["down", "hangs", "wrong key"])
async def test_a_stop_does_not_wait_for_the_outside_key(outside, client, db_session, org_and_users, admin_token,
                                                        fake, monkeypatch, fail):  # noqa: F811
    monkeypatch.setattr(audit_signer, "OUTSIDE_TIMEOUT", 0.2)
    _, agent = await _ready(client, admin_token, fake)
    body = await _manifest(client, admin_token, agent)
    outside.make()
    outside.fail, asked = fail, len(outside.asked)
    await _stop(client, admin_token, "agent", agent["id"])
    assert (await db_session.get(Agent, agent["id"])).status == "suspended"
    r = await client.get("/api/v1/agent-manifests/revocation-status", params={"manifest_id": body["manifest_id"]})
    assert r.status_code == 200 and r.json()["reason"] == "POLICY_VIOLATION"     # revoked with the stop, no sweep
    assert len(outside.asked) == asked                                          # the key was not even asked

    # what does need it says so, and works again once it answers
    r = await client.post("/api/v1/audit-logs/checkpoints", headers=auth_headers(admin_token))
    assert r.status_code == 503 and r.json()["detail"] == "audit.signer_unavailable"
    outside.fail = None
    r = await client.post("/api/v1/audit-logs/checkpoints", headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_from_one_outside_key_to_another_and_back(outside, client, db_session, org_and_users, admin_token,
                                                        admin2_token, fake):  # noqa: F811
    _, agent = await _ready(client, admin_token, fake)
    first = await _manifest(client, admin_token, agent)
    before = await _status(client, admin_token)
    await _move(client, db_session, org_and_users, admin_token, admin2_token, outside.make())
    second = await _manifest(client, admin_token, agent)
    now = await _status(client, admin_token)
    assert now["documents_key"]["fingerprint"] not in (None, before["documents_key"]["fingerprint"])
    assert second["key_fingerprint"] == now["documents_key"]["fingerprint"]
    assert second["previous_manifest_id"] == first["manifest_id"]

    back = await _move(client, db_session, org_and_users, admin_token, admin2_token, None)
    st = await _status(client, admin_token)
    assert st["current"]["fingerprint"] == back and st["current"]["held_by"] is None and st["documents_key"] is None
    third = await _manifest(client, admin_token, agent)
    assert third["key_fingerprint"] == back and third["key_certificate"] is None
    tool.check_revocations(await _revocations(client, admin_token), tool.Trust([back]))
    rep = await audit_proofs.verify_chain(db_session, org_and_users["org"].id)
    assert rep["ok"] is True and rep["key_handovers"] == 3


@pytest.mark.asyncio
async def test_keys_that_are_not_taken(outside, db_session, org_and_users):
    org, admin = org_and_users["org"].id, org_and_users["admin"].id
    used = (await db_session.execute(select(AuditSigningKey).where(AuditSigningKey.held_by == "kms"))).scalar_one()
    again = audit_signer.OutsideKey("kms", used.held_ref, used.public_key, used.pq_public_key)
    for key, code in ((outside.make(hybrid=False), "audit.key_downgrade"), (again, "audit.key_in_use"),
                      (dataclasses.replace(outside.make(), public_key="bm90IGEga2V5"), "audit.bad_outside_key")):
        with pytest.raises(audit_keys.RotationError) as e:
            await audit_keys.propose(db_session, org, admin, None, outside=key)
        assert e.value.code == code
    # its holder signs with another key than it says
    a, b = outside.make(), outside.make()
    with pytest.raises(audit_signer.SignerUnavailable):
        await audit_keys.propose(db_session, org, admin, None, outside=dataclasses.replace(a, held_ref=b.held_ref))


@pytest.mark.asyncio
async def test_both_offline_verifiers_agree(outside, client, db_session, org_and_users, admin_token, tmp_path,
                                            fake):  # noqa: F811
    from tests import test_offline_verifier as both

    if shutil.which("node") is None or not (both.VER / "node_modules" / "@noble").exists():
        pytest.skip("needs node and tools/verifier's dependencies (npm ci)")
    audit_fp = (await _status(client, admin_token))["current"]["fingerprint"]
    _, agent = await _ready(client, admin_token, fake)
    await _manifest(client, admin_token, agent)
    actor = await _agent(client, admin_token)
    action_id = await _act(client, admin_token, actor)
    trace = (await client.get(f"/api/v1/pvp/receipts/{action_id}/trace", headers=auth_headers(admin_token))).json()
    await _stop(client, admin_token, "agent", agent["id"])
    await audit_proofs.checkpoint(db_session, org_and_users["org"].id)
    inv = await _revocations(client, admin_token)

    def without(doc):
        doc = copy.deepcopy(doc)
        del doc["key"]["certificate"]
        return doc

    def altered(doc):
        """Every member of the certificate changed in turn: the random copies seldom hit it."""
        for name in doc["key"]["certificate"]:
            for value in (None, "", 7, [], "SHA256:" + "A" * 43, inv["key"]["public_key"]):
                other = copy.deepcopy(doc)
                other["key"]["certificate"][name] = value
                yield name, other

    cases = []
    for kind, doc in (("revocations", inv), ("trace", trace)):
        cases += [(f"{kind}, audit key pinned", kind, doc, {"fingerprints": [audit_fp]}), (kind, kind, doc, {}),
                  (f"{kind}, another key pinned", kind, doc, {"fingerprints": ["SHA256:" + "A" * 43]}),
                  (f"{kind}, no certificate", kind, without(doc), {"fingerprints": [audit_fp]})]
        cases += [(f"{kind}, certificate {name} {i}", kind, other, {"fingerprints": [audit_fp]})
                  for i, (name, other) in enumerate(altered(doc))]
    n, ok = both._cross(tmp_path, cases, mutants=5, seed=23)
    assert ok >= 4 and n > 200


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
