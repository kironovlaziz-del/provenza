# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Who added an agent, and who answers for it, signed with their passkey
(app/services/agent_signatures.py, docs/proof-of-authority.md):

  - the administrator who issued an enrollment token signs it - only they,
    once, while it is open; the agent's own key then signs the same one;
  - an agent without a signature works and says so; with
    require_signed_enrollment on, a token works only once it is signed;
  - an agent's owner signs for an agent that is already there, and a new
    owner is not taken to have signed what the one before did;
  - Proof of Authority carries it, and the standalone verifier follows it
    from the passkey to the key that signed the action.
"""

import copy
import secrets

import pytest
from sqlalchemy import select, text

from app.models.agent import Agent
from app.models.audit_log import AIAuditLog
from app.models.user import User
from app.pvp import signed_policy
from tests import signer
from tests.conftest import auth_headers
from tests.enrollment_helpers import enroll, enroll_with, issue, new_keys, rotate
from tests.test_file_schemas import FILE, _errors
from tests.test_policy_release import _release
from tests.test_pvp_receipts import _act, _agent, tool

A = "/api/v1/agents"
E = "/api/v1/agent-enrollment"
pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def _fresh_cache():
    signed_policy.forget()
    yield
    signed_policy.forget()


async def _signed_post(client, token, base, change=None, by=None):
    """Sign as the web interface does: the statement, then it with the session key's signature."""
    s = await signer.signer(client, by or token)
    r = await client.post(base + "/statement", headers=auth_headers(token))
    if r.status_code != 200:
        return r
    st = r.json()["statement"]
    if change:
        change(st)
    return await client.post(base + "/sign", json={"statement": st, "signature": s.sign(st)},
                             headers=auth_headers(token))


async def _sign_token(client, token, enrollment_id, **kw):
    return await _signed_post(client, token, f"{E}/tokens/{enrollment_id}", **kw)


async def _sign_owner(client, token, agent_id, **kw):
    return await _signed_post(client, token, f"{A}/{agent_id}/owner", **kw)


async def _joined(client, token, sign=True, **template):
    """An agent that joined with a token its administrator signed."""
    tok = await issue(client, token, name="bot-" + secrets.token_hex(3), capabilities=["read"],
                      allowed_tools=["db.read"], **template)
    if sign:
        r = await _sign_token(client, token, tok["id"])
        assert r.status_code == 200, r.text
    keys = new_keys(template.get("require_hybrid", False))
    r = await enroll_with(client, tok["token"], keys)
    assert r.status_code == 200, r.text
    return {"id": r.json()["agent_id"], "api_key": r.json()["api_key"], "name": tok["name"], **keys}, tok


async def _said(client, token, agent_id):
    r = await client.get(f"{A}/{agent_id}/accountability", headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _authority(client, token, agent):
    action = await _act(client, token, agent)
    r = await client.get(f"/api/v1/pvp/authority/{action}", headers=auth_headers(token))
    assert r.status_code == 200, r.text
    assert _errors(FILE + "authority.schema.json", r.json()) == []
    return r.json()


async def _strict(client, token, on=True):
    r = await client.put("/api/v1/agent-identity/settings", json={
        "require_agent_key": False, "rotation_grace_minutes": 60, "allow_direct_registration": True,
        "require_signed_enrollment": on}, headers=auth_headers(token))
    assert r.status_code == 200, r.text


async def _admin(db, org_id):
    """Another administrator of the organization, and their token."""
    from app.core.security import get_password_hash

    u = User(org_id=org_id, email=f"adm-{secrets.token_hex(3)}@provenza.example", name="Second",
             hashed_password=get_password_hash(signer.PASSWORD), role="admin", status="active")
    db.add(u)
    await db.commit()
    return u


async def _login(client, u, org="test-org"):
    r = await client.post("/api/v1/auth/login", json={"org_slug": org, "email": u.email, "password": signer.PASSWORD})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _code(r):
    d = r.json()["detail"]
    return d["code"] if isinstance(d, dict) else d


def _fails(doc, *args):
    with pytest.raises(tool.Fail) as e:
        tool.check_authority(doc, *args)
    return str(e.value)


# ------------------------------------------------------------------ an enrollment

async def test_whoever_issues_the_token_signs_what_it_is_for(client, admin_token, db_session, org_and_users):
    tok = await issue(client, admin_token, name="payer", capabilities=["pay", "read"], allowed_tools=["b", "a"])
    assert tok["signature"] is None and tok["signature_required"] is False
    r = await client.post(f"{E}/tokens/{tok['id']}/statement", headers=auth_headers(admin_token))
    await signer.signer(client, admin_token)        # signs in with the passkey first
    assert r.status_code == 403 and _code(r) == "session.not_certified"
    st = (await client.post(f"{E}/tokens/{tok['id']}/statement", headers=auth_headers(admin_token))).json()["statement"]
    assert (st["type"], st["enrollment_id"], st["purpose"], st["name"]) == \
        ("provenza.agent.enrollment", tok["id"], "new", "payer")
    assert st["allowed_tools"] == ["a", "b"] and st["capabilities"] == ["pay", "read"]

    # not what was shown to them, not by another key
    r = await _sign_token(client, admin_token, tok["id"], change=lambda s: s.update(allowed_tools=["a", "b", "c"]))
    assert r.status_code == 422 and _code(r) == "session.statement_mismatch"
    r = await client.post(f"{E}/tokens/{tok['id']}/sign", json={"statement": st, "signature": "AAAA"},
                          headers=auth_headers(admin_token))
    assert r.status_code == 403 and _code(r) == "session.bad_signature"
    r = await _sign_token(client, admin_token, tok["id"])
    assert r.status_code == 200 and r.json()["passkey_fingerprint"].startswith("SHA256:"), r.text
    r = await _sign_token(client, admin_token, tok["id"])
    assert r.status_code == 409 and _code(r) == "agent_signature.already_signed"
    listed = (await client.get(f"{E}/tokens", headers=auth_headers(admin_token))).json()
    assert next(x for x in listed if x["id"] == tok["id"])["signature"]["user_id"] == st["user_id"]

    # another administrator's token is theirs to sign
    other = await _login(client, await _admin(db_session, org_and_users["org"].id))
    tok = await issue(client, admin_token, name="x")
    r = await _sign_token(client, other, tok["id"])
    assert r.status_code == 403 and _code(r) == "agent_signature.not_yours"
    # used: too late to say so
    assert (await enroll_with(client, tok["token"], new_keys())).status_code == 200
    r = await _sign_token(client, admin_token, tok["id"])
    assert r.status_code == 409 and _code(r) == "agent_signature.enrollment_closed"


async def test_who_added_it_is_said_and_audited(client, admin_token, db_session):
    agent, tok = await _joined(client, admin_token)
    said = await _said(client, admin_token, agent["id"])
    by = said["added"]["signature"]
    assert said["added"]["how"] == "enrollment" and said["added"]["email"] and by["user_id"] == said["added"]["user_id"]
    # whoever added it owns it, and has signed for it already
    assert said["owner"]["signature"] == by and said["owner"]["user_id"] == by["user_id"]
    logs = {(x.entity_type, x.action): x for x in (await db_session.execute(select(AIAuditLog).where(
        ((AIAuditLog.entity_type == "agent") & (AIAuditLog.entity_id == agent["id"])) |
        ((AIAuditLog.entity_type == "agent_enrollment") & (AIAuditLog.entity_id == tok["id"]))))).scalars()}
    assert logs["agent_enrollment", "signed"].metadata_json == {
        "statement_sha256": by["statement_sha256"], "passkey_fingerprint": by["passkey_fingerprint"]}
    assert logs["agent", "agent_enrolled"].metadata_json["enrollment_statement_sha256"] == by["statement_sha256"]

    # not signed: it works, and says so; registered directly: its administrator is known, no signature
    plain, _ = await _joined(client, admin_token, sign=False)
    said = await _said(client, admin_token, plain["id"])
    assert said["added"]["user_id"] and said["added"]["signature"] is None and said["owner"]["signature"] is None
    direct = await _agent(client, admin_token)
    said = await _said(client, admin_token, direct["id"])
    assert said["added"]["how"] == "direct" and said["added"]["user_id"] and said["added"]["signature"] is None

    # what they signed is never changed
    for q in ("UPDATE agent_signatures SET user_id = user_id", "DELETE FROM agent_signatures"):
        with pytest.raises(Exception, match="append-only"):
            async with db_session.begin_nested():
                await db_session.execute(text(q))


async def test_an_organization_can_want_every_enrollment_signed(client, admin_token):
    await signer.signer(client, admin_token)
    tok = await issue(client, admin_token, name="late")
    await _strict(client, admin_token)
    r = await client.post(f"{E}/challenge", json={"token": tok["token"]})
    assert r.status_code == 403 and _code(r) == "enrollment.not_signed"
    r = await client.post(f"{A}/register", json={"name": "x", "agent_type": "custom", "public_key":
                                                new_keys()["public_key"]}, headers=auth_headers(admin_token))
    assert r.status_code == 403 and _code(r) == "agent.enrollment_required", "around it"
    assert (await _sign_token(client, admin_token, tok["id"])).status_code == 200
    r = await enroll_with(client, tok["token"], new_keys())
    assert r.status_code == 200, r.text
    r = await client.post(f"{A}/{r.json()['agent_id']}/signing-key", json={"public_key": new_keys()["public_key"]},
                          headers=auth_headers(admin_token))
    assert r.status_code == 403 and _code(r) == "agent.proof_required"
    # a new key is let in like a new agent
    tok = await issue(client, admin_token, purpose="rekey", agent_id=(await _said_id(client, admin_token)))
    assert tok["signature_required"] is True
    r = await client.post(f"{E}/challenge", json={"token": tok["token"]})
    assert _code(r) == "enrollment.not_signed"


async def _said_id(client, token):
    return (await client.get(A + "/", headers=auth_headers(token))).json()["items"][0]["id"]


async def test_turned_on_after_the_agent_asked_it_still_counts(client, admin_token):
    """The setting is looked at when the agent joins, not only when it asks for a challenge."""
    from tests.enrollment_helpers import sign_both

    tok, keys = await issue(client, admin_token, name="between"), new_keys()
    ch = (await client.post(f"{E}/challenge", json={"token": tok["token"]})).json()
    await _strict(client, admin_token)
    st = {"type": "provenza.agent.enroll", "v": 1, "challenge": ch["challenge"], "org_id": ch["org_id"],
          "enrollment_id": ch["enrollment_id"], "public_key": keys["public_key"], "pq_public_key": None,
          "name": "between"}
    r = await client.post(f"{E}/enroll", json={"token": tok["token"], "challenge": ch["challenge"],
                                              "public_key": keys["public_key"], "signature": sign_both(keys, st)[0]})
    assert r.status_code == 403 and _code(r) == "enrollment.not_signed"


async def test_the_setting_is_signed_policy(client, admin_token):
    """Left out while off, so older releases still match; once signed on, turned
    off only by a release."""
    r = await _release(client, admin_token)
    assert "require_signed_enrollment" not in str(r)
    await _strict(client, admin_token)
    await _release(client, admin_token)
    signed_policy.forget()
    await _strict(client, admin_token, on=False)
    signed_policy.forget()
    tok = await issue(client, admin_token, name="x")
    assert tok["signature_required"] is True


# ------------------------------------------------------------------ an owner

async def test_the_owner_signs_for_an_agent_that_is_there(client, admin_token, db_session, org_and_users):
    agent = await _agent(client, admin_token)
    await signer.signer(client, admin_token)
    second = await _admin(db_session, org_and_users["org"].id)
    other = await _login(client, second)
    r = await _sign_owner(client, other, agent["id"])
    assert r.status_code == 403 and _code(r) == "agent_signature.not_owner"
    r = await _sign_owner(client, admin_token, agent["id"])
    assert r.status_code == 200, r.text
    said = await _said(client, admin_token, agent["id"])
    assert said["owner"]["signature"]["statement_sha256"] == r.json()["statement_sha256"]
    assert said["added"]["signature"] is None, "who added it is not signed after the fact"
    rows = (await client.get("/api/v1/agent-identity/", headers=auth_headers(admin_token))).json()["agents"]
    assert next(x for x in rows if x["agent_id"] == agent["id"])["owner_signed_at"]

    # handed over: the new owner has signed nothing yet, and the old one's word does not count for them
    r = await client.put(f"{A}/{agent['id']}/owner", json={"owner_user_id": second.id}, headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    said = await _said(client, admin_token, agent["id"])
    assert said["owner"]["user_id"] == second.id and said["owner"]["signature"] is None
    assert (await _authority(client, admin_token, agent))["sponsor"] is None
    assert (await _sign_owner(client, other, agent["id"])).status_code == 200
    # and back: a new word is needed
    first = said["added"]["user_id"]
    await client.put(f"{A}/{agent['id']}/owner", json={"owner_user_id": first}, headers=auth_headers(admin_token))
    assert (await _said(client, admin_token, agent["id"]))["owner"]["signature"] is None

    a = await db_session.get(Agent, agent["id"], populate_existing=True)
    a.status = "retired"
    await db_session.commit()
    assert _code(await _sign_owner(client, admin_token, agent["id"])) == "agent.retired"


async def test_another_organization_sees_and_signs_nothing(client, admin_token, db_session):
    from tests.conftest import _create_org_with_admin_and_approver

    agent, _ = await _joined(client, admin_token)
    tok = await issue(client, admin_token, name="x")
    stranger = await _login(client, (await _create_org_with_admin_and_approver(
        db_session, org_slug="other", admin_email="a@other.example", approver_email="b@other.example"))["admin"], "other")
    await signer.signer(client, stranger)
    assert (await client.get(f"{A}/{agent['id']}/accountability", headers=auth_headers(stranger))).status_code == 404
    assert (await _sign_owner(client, stranger, agent["id"])).status_code == 404
    assert (await _sign_token(client, stranger, tok["id"])).status_code == 404


# ------------------------------------------------------------------ Proof of Authority

async def test_proof_of_authority_starts_with_who_let_the_agent_in(client, admin_token):
    agent, tok = await _joined(client, admin_token)
    await _release(client, admin_token)
    doc = await _authority(client, admin_token, agent)
    assert [k["kind"] for k in doc["sponsor"]["keys"]] == ["enrollment"] and doc["sponsor"]["owner"] is None
    _, lines, gaps = tool.check_authority(doc)
    assert gaps == [], gaps
    line = next(x for x in lines if x.startswith("added:"))
    assert f"added as '{agent['name']}' by admin" in line and f"#{tok['id']}" in line and "listed" in line

    # its key rotated, and its owner signed for the new one
    r, new = await rotate(client, agent)
    assert r.status_code == 200, r.text
    agent.update(new)
    assert (await _sign_owner(client, admin_token, agent["id"])).status_code == 200
    await _release(client, admin_token)
    doc = await _authority(client, admin_token, agent)
    assert [k["kind"] for k in doc["sponsor"]["keys"]] == ["enrollment", "rotation"]
    _, lines, gaps = tool.check_authority(doc)
    assert gaps == [] and any("rotated 1 time(s) since" in x for x in lines), (lines, gaps)
    assert any(x.startswith("owner:") for x in lines)

    other, _ = await _joined(client, admin_token)
    theirs = (await _authority(client, admin_token, other))["sponsor"]
    s = "sponsor"
    for change, why in (
        (lambda d: d[s]["enrollment"]["statement"].update(allowed_tools=["everything"]), "session key's signature"),
        (lambda d: d[s]["enrollment"]["statement"].update(user_id=999), "another session"),
        (lambda d: d[s]["keys"][0]["statement"].update(enrollment_id=1), "Ed25519 signature does not verify"),
        (lambda d: d[s]["keys"].pop(), "not to"),
        (lambda d: d[s]["keys"].pop(0), "did not sign an enrollment"),
        (lambda d: d[s].update(keys=[]), "did not sign an enrollment"),
        (lambda d: d[s].update(enrollment=theirs["enrollment"]), "the person signed enrollment"),
        (lambda d: d.update(sponsor=theirs), "leads to key"),
        (lambda d: d[s]["keys"][1].update(old_signature=d[s]["keys"][1]["signature"]), "by the key before"),
        (lambda d: d[s]["owner"]["statement"].update(agent_id=other["id"]), "not for agent"),
        (lambda d: d[s]["owner"].update(signature=d[s]["enrollment"]["signature"]), "owner: the session key"),
        (lambda d: d.update(sponsor={"keys": [], "enrollment": None, "owner": None}), "carries no signature"),
    ):
        bad = copy.deepcopy(doc)
        change(bad)
        assert why in _fails(bad), why


async def test_a_hybrid_key_and_a_new_one_for_a_lost_key(client, admin_token):
    agent, _ = await _joined(client, admin_token, require_hybrid=True)
    if not agent["pq_public_key"]:
        pytest.skip("ML-DSA-65 needs cryptography >= 48")
    doc = await _authority(client, admin_token, agent)
    tool.check_authority(doc)
    bad = copy.deepcopy(doc)
    bad["sponsor"]["keys"][0]["pq_signature"] = None
    assert "ML-DSA-65" in _fails(bad)

    tok = await issue(client, admin_token, purpose="rekey", agent_id=agent["id"])
    assert (await _sign_token(client, admin_token, tok["id"])).status_code == 200
    keys = new_keys(True)
    r = await enroll_with(client, tok["token"], keys)
    assert r.status_code == 200, r.text
    agent.update(keys)
    doc = await _authority(client, admin_token, agent)
    assert [k["kind"] for k in doc["sponsor"]["keys"]] == ["rekey"]
    _, lines, _ = tool.check_authority(doc)
    assert any("was given a new key by" in x for x in lines), lines


async def test_nobody_signed(client, admin_token):
    agent = await enroll(client, admin_token, allowed_tools=("db.read",))
    doc = await _authority(client, admin_token, agent)
    assert doc["sponsor"] is None
    _, lines, _ = tool.check_authority(doc)
    assert any("nobody signed for agent" in x for x in lines), lines
