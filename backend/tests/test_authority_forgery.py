# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Red team of Proof of Authority (docs/proof-of-authority.md): forgeries the
standalone tools/provenza_audit.py must refuse, beyond the one-change cases
of sdk/testdata/authority-vectors.json.

Two kinds of forger:
  - someone holding the file, with keys of their own: they may rewrite
    anything the file does not sign or seal (tests/forgery.py);
  - a server that writes what it likes into evidence and seals it with the
    real audit key: modelled by handing the verifier an action as such a
    server would seal it (the receipt check patched), so only the checks
    after the seal decide.
"""

import copy
import json

import pytest

from app.pvp import signed_policy
from tests import forgery
from tests.conftest import auth_headers
from tests.delegation_helpers import delegation_body
from tests.test_authority_vectors import CASES
from tests.test_policy_release import _release
from tests.test_proof_of_authority import _authority
from tests.test_pvp_receipts import _act, _agent, tool


@pytest.fixture(autouse=True)
def _fresh_cache():
    signed_policy.forget()
    yield
    signed_policy.forget()


def _sealed_as(monkeypatch, **changes):
    """The receipt check as a lying server would pass it: the real one, then
    the action (and checkpoint) changed after the seal was checked."""
    real = tool.check_receipt

    def check_receipt(doc, *a, **kw):
        action, cp, fp = real(doc, *a, **kw)
        action = {**action, **changes.get("action", {})}
        return action, {**cp, **changes.get("checkpoint", {})}, fp
    monkeypatch.setattr(tool, "check_receipt", check_receipt)


def _fails(doc, *args, **kw):
    with pytest.raises(tool.Fail) as e:
        tool.check_authority(doc, *args, **kw)
    return str(e.value)


def _doc(name):
    return copy.deepcopy(CASES[name]["document"])


# ---------------------------------------------------------------------------
# Someone holding the file
# ---------------------------------------------------------------------------

def test_a_re_signed_release_cannot_borrow_a_trusted_fingerprint():
    """A passkey's fingerprint is computed from the key, everywhere - never
    read from the file."""
    full = CASES["authority/task-mcp-signed"]
    admin = full["args"]["passkey"][0]
    doc = forgery.resign_first_release(full["document"], admin)
    assert "fingerprint is not its key's" in _fails(doc, passkey_fps=[admin])
    assert "fingerprint is not its key's" in _fails(doc)          # a manifest that lies is refused outright
    # the same forgery, honest about its passkey: verifies only for someone who pins nothing
    honest = forgery.resign_first_release(full["document"])
    assert "none of the passkeys you gave" in _fails(honest, passkey_fps=[admin])
    _, lines, gaps = tool.check_authority(honest)
    policy = next(x for x in lines if x.startswith("policy:"))
    assert admin not in policy                                     # the forger's passkey is what is shown
    assert any(g.startswith("task:") for g in gaps)               # and the real task's signer is not listed


def test_an_approver_listed_with_a_borrowed_fingerprint_is_not_listed():
    """_signer_of_passkey reads who a passkey is from the key, not the label."""
    manifest = {"signers": {"3": {"role": "approver", "passkeys": {"x": {
        "public_key": forgery.spki(forgery.SoftAuthenticator()), "fingerprint": "SHA256:real-approver"}}}}}
    assert tool._signer_of_passkey(manifest, "SHA256:real-approver") is None


def test_who_administers_teams_approves_for_their_agents_only():
    signed = {"signers": {"3": {"role": "user", "teams": [10]}, "4": {"role": "approver"}}}
    bundle = {"agents": {"1": {"team_id": 10}, "2": {"team_id": 11}, "5": {"team_id": None}}}
    outside = [tool._outside_their_teams(signed, bundle, who, agent) for who, agent in (
        ("3", 1), ("3", 2), ("3", 5), ("3", 6), ("4", 2))]
    assert outside == [False, True, True, True, False]


def test_a_file_with_a_member_twice_is_refused(tmp_path):
    """Parsers disagree on which value of a repeated member wins: what one
    reader sees would not be what another verified."""
    text = json.dumps(_doc("authority/task-mcp-signed"))
    f = tmp_path / "dup.json"
    f.write_text(text.replace('"type": "authority"', '"type": "authority", "type": "authority"', 1))
    with pytest.raises(SystemExit) as e:
        tool.main(["authority", str(f)])
    assert e.value.code == 2


@pytest.mark.asyncio
async def test_a_hop_from_another_chain_is_refused(client, admin_token):
    """A genuine hop the delegating agent signed for chain A, shown in chain B."""
    lead, helper, third, other = [await _agent(client, admin_token) for _ in range(4)]
    r = await client.post(f"/api/v1/agents/{lead['id']}/delegate",
                          json=delegation_body(lead, helper["id"], "read", ["read"], tools=["db.read"]),
                          headers=auth_headers(admin_token))
    chain_a = r.json()["chain_id"]
    r = await client.post(f"/api/v1/agents/{helper['id']}/delegate",
                          json=delegation_body(helper, third["id"], "read", ["read"], chain_id=chain_a,
                                               tools=["db.read"]), headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    hop_a = (await _authority(client, admin_token, await _act(client, admin_token, third, chain_id=chain_a)))[
        "delegation"]["hops"][-1]
    assert hop_a["signed_payload"]["chain_id"] == chain_a
    r = await client.post(f"/api/v1/agents/{other['id']}/delegate",
                          json=delegation_body(other, third["id"], "read", ["read"], tools=["db.read"]),
                          headers=auth_headers(admin_token))
    chain_b = r.json()["chain_id"]
    doc = await _authority(client, admin_token, await _act(client, admin_token, third, chain_id=chain_b))
    tool.check_authority(doc)
    doc["delegation"].update(root_agent_id=helper["id"], hops=[dict(hop_a, chain_id=chain_b)])
    assert f"signed for chain {chain_a}, not chain {chain_b}" in _fails(doc)


# ---------------------------------------------------------------------------
# A server that seals what it likes
# ---------------------------------------------------------------------------

def test_a_release_that_had_expired_or_was_not_yet_signed(monkeypatch):
    doc = _doc("authority/task-mcp-signed")
    bundle = doc["releases"][-1]["bundle"]
    _sealed_as(monkeypatch, action={"recorded_at": bundle["not_after"] + tool.CHECK_WINDOW + 1})
    assert "had expired" in _fails(doc)
    signed_at = min(s["statement"]["issued_at"] for s in doc["releases"][-1]["signatures"])
    _sealed_as(monkeypatch, action={"recorded_at": signed_at - tool.CLOCK_SKEW - 1})
    assert "signed after the action" in _fails(doc)


def test_everything_belongs_to_the_audit_logs_organization(monkeypatch):
    """The organization is the signed checkpoint's - not what the file says."""
    doc = _doc("authority/task-mcp-signed")
    org = doc["org_id"]
    _sealed_as(monkeypatch, checkpoint={"org_id": org + 1})
    assert "the file names organization" in _fails(doc)
    del doc["org_id"]
    assert f"another organization's, not organization {org + 1}" in _fails(doc)


def test_an_approval_from_another_organization(monkeypatch):
    doc = _doc("authority/approved")
    real = tool.check_proof

    def check_proof(*a, **kw):
        payload, cp, fp = real(*a, **kw)
        return {**payload, "org_id": cp["org_id"] + 1}, {**cp, "org_id": cp["org_id"] + 1}, fp
    monkeypatch.setattr(tool, "check_proof", check_proof)
    with pytest.raises(tool.Fail, match="approval: signed in another organization"):
        tool.check_receipt(doc["receipt"], tool.Trust())


def test_a_task_for_another_agent_needs_the_real_chain(monkeypatch):
    """A task counts for the root of the action's own delegation chain - the
    one walked through signed hops - never for a root the file merely names."""
    doc = _doc("authority/task-mcp-signed")
    seen = []
    real = tool.check_mandate
    def check_mandate(m, a, org, root):
        seen.append((org, root))
        return real(m, a, org, root)
    monkeypatch.setattr(tool, "check_mandate", check_mandate)
    doc["delegation"] = {"chain_id": 77, "root_agent_id": doc["mandate"]["statement"]["agent_id"] + 1, "hops": []}
    tool.check_authority(doc)
    assert seen == [(doc["org_id"], None)]        # the action is in no chain: no root at all


@pytest.mark.asyncio
async def test_a_delegation_past_its_lifetime(client, admin_token, monkeypatch):
    lead, helper = await _agent(client, admin_token), await _agent(client, admin_token)
    r = await client.post(f"/api/v1/agents/{lead['id']}/delegate",
                          json=delegation_body(lead, helper["id"], "read", ["read"], tools=["db.read"],
                                               expires_in=3600), headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    doc = await _authority(client, admin_token, await _act(client, admin_token, helper, chain_id=r.json()["chain_id"]))
    tool.check_authority(doc)
    issued = doc["delegation"]["hops"][-1]["signed_payload"]["issued_at"]
    _sealed_as(monkeypatch, action={"recorded_at": issued + 3600 + tool.CHECK_WINDOW + 1})
    assert "had expired when the action was recorded" in _fails(doc)


@pytest.mark.asyncio
async def test_a_proxy_key_registered_after_the_release(client, admin_token):
    """The witness's key is named against the signed manifest: one the
    manifest does not list is reported, not passed as a known proxy."""
    from tests.test_egress_proxy import P, _check, _px, _redeem, _setup, charge
    from tests.test_proxy_witness import _fields, _registered

    _, proxy, agent = await _setup(client, admin_token)
    await _release(client, admin_token)
    key = await _registered(client, proxy)
    chk = await _check(client, agent, charge())
    assert (await _redeem(client, proxy, chk["check_id"], charge())).json()["allowed"]
    output = {"status": 200, "response_sha256": None, "response_bytes": 0}
    done = await client.post(f"{P}/complete", json={"check_id": chk["check_id"], **output,
                                                   "receipt": key.receipt(**_fields(chk, agent, charge(), output))},
                             headers=_px(proxy))
    assert done.status_code == 200, done.text
    _, lines, gaps = tool.check_authority(await _authority(client, admin_token, done.json()["action_id"]))
    assert any(g.startswith("witness:") and "not in the signed manifest" in g for g in gaps), gaps
    assert not any(x.startswith("witness:") for x in lines)


def test_the_samples_still_name_every_link():
    """The red team's checks leave the genuine files as they were."""
    for name in ("authority/task-mcp-signed", "authority/approved", "authority/delegated"):
        c = CASES[name]
        _, _, gaps = tool.check_authority(c["document"], tool.Trust(c["args"]["fingerprint"]),
                                          c["args"].get("agent_fingerprint"), c["args"].get("passkey"))
        assert gaps == [], (name, gaps)


def test_a_manifest_without_a_relying_party_is_reported():
    """A release signed before manifests named the relying party: which site
    the passkeys signed for is reported as not checked, not passed silently."""
    doc = _doc("authority/task-mcp-signed")
    del doc["releases"][0]["manifest"]["rp_id"]
    _, lines, gaps = tool.check_authority(forgery.resign_first_release(doc))
    assert any(g.startswith("passkeys:") and "names no relying party" in g for g in gaps), gaps
    assert not any(x.startswith("passkeys:") for x in lines)
    _, lines, gaps = tool.check_authority(_doc("authority/task-mcp-signed"))
    assert any(x.startswith("passkeys:") and "localhost" in x for x in lines)
