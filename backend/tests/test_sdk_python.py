# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The Python SDK (sdk/python) against this server - not a fake.

The agent is enrolled the way tools/provenza_sign.py enrolls (keys made on
the agent's side), its identity file is written in the CLI's format, and the
SDK takes it from there: governed async tools, a denied tool, and a receipt
that the standalone verifier accepts for the agent's own key fingerprint.
"""

import importlib.util
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport

from app.main import app
from tests.conftest import auth_headers
from tests.enrollment_helpers import enroll

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

from provenza import Agent, ProvenzaDenied  # noqa: E402
from provenza import identity as ids  # noqa: E402
from provenza.crypto import Keys  # noqa: E402

_spec = importlib.util.spec_from_file_location("provenza_audit_tool_sdk", ROOT / "tools" / "provenza_audit.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)


async def _sdk_agent(client, admin_token, tmp_path):
    enrolled = await enroll(client, admin_token, name="sdk-bot", capabilities=("read",), allowed_tools=("db.read",))
    path = tmp_path / "sdk-bot.json"
    ids.save(ids.Identity(keys=Keys(enrolled["private_key"], enrolled["public_key"]), server="http://test",
                          agent_id=enrolled["id"], api_key=enrolled["api_key"], name="sdk-bot"), path)
    return Agent("sdk-bot", server_url="http://test", identity_path=str(path),
                 async_transport=ASGITransport(app=app))


@pytest.mark.asyncio
async def test_sdk_governs_records_and_proves(client, admin_token, tmp_path):
    agent = await _sdk_agent(client, admin_token, tmp_path)

    @agent.tool(name="db.read")
    async def read(query: str) -> dict:
        return {"rows": 2, "query": query}

    @agent.tool(name="stripe.charge")
    async def charge(amount: int) -> dict:
        raise AssertionError("a denied tool must not run")

    assert await read("select 1") == {"rows": 2, "query": "select 1"}
    with pytest.raises(ProvenzaDenied) as denied:
        await charge(100)
    assert denied.value.action_id is not None          # the refused attempt is on record

    actions = (await client.get("/api/v1/agents/actions/", params={"agent_id": agent.agent_id},
                                headers=auth_headers(admin_token))).json()["items"]
    by_tool = {a["tool_name"]: a for a in actions}
    assert by_tool["db.read"]["policy_check_result"] == "allowed" and by_tool["db.read"]["signature"]
    assert by_tool["stripe.charge"]["policy_check_result"] == "denied"

    receipt = (await client.get(f"/api/v1/pvp/receipts/{by_tool['db.read']['id']}",
                                headers=auth_headers(admin_token))).json()
    # the auditor checks the signature against the fingerprint the agent's owner holds
    action, _, _ = tool.check_receipt(receipt, tool.Trust(), agent.fingerprint)
    assert action["tool_name"] == "db.read"
    await agent.aclose()


@pytest.mark.asyncio
async def test_sdk_permit_from_this_server_runs_the_tool_once(client, admin_token, tmp_path, db_session):
    """The agent's check carries a permit; the tool's verifier (provenza.permit)
    takes the JWKS from this server, verifies it, and redeems it here - once."""
    from app.models.agent import Agent as AgentRow
    from app.models.organization import Organization
    from provenza.permit import PermitError, PermitVerifier

    agent = await _sdk_agent(client, admin_token, tmp_path)
    payload = {"query": "select 1"}
    chk = await agent.acheck("db.read", payload)
    assert chk.allowed and chk.permit
    org_id = (await db_session.get(AgentRow, agent.agent_id)).org_id
    slug = (await db_session.get(Organization, org_id)).slug
    verifier = PermitVerifier("http://test", slug, async_transport=ASGITransport(app=app))
    permit = await verifier.averify(chk.permit_headers["Provenza-Permit"], tool="db.read", input=payload)
    assert permit.redeemed and permit.agent_id == agent.agent_id
    with pytest.raises(PermitError) as e:
        await verifier.averify(chk.permit, tool="db.read", input=payload)
    assert e.value.code == "permit.redeemed"
    await agent.arecord(chk, {"rows": 1})


@pytest.mark.asyncio
async def test_sdk_invokes_an_http_tool_through_provenza(client, admin_token, tmp_path, monkeypatch):
    """agent.ainvoke: one signed request; this server checks, calls the API with
    the key it holds, records. The agent holds no credential of the API."""
    from app.core.config import settings
    from tests.test_http_tools import _Api

    monkeypatch.setattr(settings, "OUTBOUND_PRIVATE_ALLOWLIST", "127.0.0.1")
    api = _Api()
    try:
        r = await client.post("/api/v1/http-tools", json={
            "name": "db.read", "method": "POST", "url": api.base + "/query",
            "input_schema": {"type": "object", "required": ["query"], "properties": {"query": {"type": "string"}}},
        }, headers=auth_headers(admin_token))
        assert r.status_code == 200, r.text
        agent = await _sdk_agent(client, admin_token, tmp_path)
        out = await agent.ainvoke("db.read", {"query": "select 1"})
        assert out["status"] == 200 and out["body"]["ok"] is True and out["action_id"]
        assert "Authorization" not in api.calls[-1]["headers"]   # no credential here (app/pvp/sealed.py)
        with pytest.raises(ProvenzaDenied):
            await agent.ainvoke("db.read", {"query": 1})
        assert len(api.calls) == 1
    finally:
        api.close()


@pytest.mark.asyncio
async def test_sdk_egress_selfcheck(client, admin_token, tmp_path, monkeypatch):
    """agent.aegress_selfcheck against this server: a closed target -> confined;
    a target this host can reach -> open (and the server records it)."""
    import socket

    from app.core.config import settings

    agent = await _sdk_agent(client, admin_token, tmp_path)
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()                                         # nothing listens there
    monkeypatch.setattr(settings, "EGRESS_PROBE_TARGETS", f"127.0.0.1:{port}")
    out = await agent.aegress_selfcheck(timeout=1.0)
    assert out["verdict"] == "confined" and out["results"] == [{"target": f"127.0.0.1:{port}", "reachable": False}]

    listening = socket.socket()
    listening.bind(("127.0.0.1", 0))
    listening.listen(1)
    try:
        monkeypatch.setattr(settings, "EGRESS_PROBE_TARGETS", f"127.0.0.1:{listening.getsockname()[1]}")
        assert (await agent.aegress_selfcheck(timeout=1.0))["verdict"] == "open"
    finally:
        listening.close()


@pytest.mark.asyncio
async def test_sdk_attests_where_it_runs(client, admin_token, tmp_path):
    """agent.aattest with an OIDC workload token: the server's policy passes it,
    and binds the agent to that workload."""
    from tests.test_attestation_oidc import Issuer, _default, _policy

    issuer = Issuer()
    pol = await _policy(client, admin_token, issuer, claim_rules={"repository": ["provenza/agents"]})
    agent = await _sdk_agent(client, admin_token, tmp_path)
    await _default(client, admin_token, pol["id"])
    try:
        res = await agent.aattest(issuer.token())
        assert res["ok"] is True and res["identity"]["sub"] == "repo:provenza/agents:ref:refs/heads/main"
        assert (await agent.aattest(issuer.token(repository="provenza/other")))["ok"] is False
    finally:
        await _default(client, admin_token, 0)


@pytest.mark.asyncio
async def test_sdk_approval_holds_for_the_state_it_was_given_in(client, admin_token, approver_token, tmp_path,
                                                                db_session):
    """A tool with a state function: held, approved in the state the person
    saw; the repeat runs in that state, the tool's verifier compares it - and
    in another state the call waits for a person again."""
    from app.models.agent import Agent as AgentRow
    from app.models.organization import Organization
    from app.core.agent_signing import content_hash
    from provenza import ProvenzaApprovalRequired
    from provenza.permit import PermitError, PermitVerifier
    from tests import signer

    enrolled = await enroll(client, admin_token, name="state-bot", capabilities=("read",),
                            allowed_tools=("invoices.pay",))
    path = tmp_path / "state-bot.json"
    ids.save(ids.Identity(keys=Keys(enrolled["private_key"], enrolled["public_key"]), server="http://test",
                          agent_id=enrolled["id"], api_key=enrolled["api_key"], name="state-bot"), path)
    agent = Agent("state-bot", server_url="http://test", identity_path=str(path),
                  async_transport=ASGITransport(app=app))
    r = await client.post("/api/v1/agents/policies/", json={"name": "hold-pay", "priority": 100,
                                                             "rules": {"require_approval_tools": ["invoices.pay"]}},
                          headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    ledger = {"INV-7": "open"}
    paid = []

    async def state(args):
        return {"invoice_status": ledger[args["invoice"]]}

    @agent.tool(name="invoices.pay", state=state)
    async def pay(invoice: str, amount: int) -> dict:
        paid.append(invoice)
        return {"ok": True}

    with pytest.raises(ProvenzaApprovalRequired) as held:
        await pay("INV-7", 120)
    action_id = held.value.action_id
    packet = (await client.get(f"/api/v1/agents/actions/{action_id}/review",
                               headers=auth_headers(approver_token))).json()
    assert packet["state"]["values"] == {"invoice_status": "open"}
    r = await signer.approve(client, approver_token, action_id, packet["verified"]["input_sha256"],
                             state_sha256=packet["state"]["sha256"])
    assert r.status_code == 200, r.text

    # the same call in the same state: it runs, once; its permit names the state
    chk = await agent.acheck("invoices.pay", {"invoice": "INV-7", "amount": 120},
                             state={"invoice_status": "open"})
    assert chk.allowed and chk.state_sha256 == content_hash({"invoice_status": "open"})
    org_id = (await db_session.get(AgentRow, agent.agent_id)).org_id
    slug = (await db_session.get(Organization, org_id)).slug
    verifier = PermitVerifier("http://test", slug, async_transport=ASGITransport(app=app))
    with pytest.raises(PermitError) as e:      # the tool reads the state itself: it changed meanwhile
        await verifier.averify(chk.permit, tool="invoices.pay", input={"invoice": "INV-7", "amount": 120},
                               state={"invoice_status": "paid"})
    assert e.value.code == "permit.state_changed"
    permit = await verifier.averify(chk.permit, tool="invoices.pay", input={"invoice": "INV-7", "amount": 120},
                                    state={"invoice_status": "open"})
    assert permit.redeemed and permit.state_sha256 == chk.state_sha256
    await agent.arecord(chk, {"ok": True})

    # approved again - but the invoice was paid by someone else before the repeat
    with pytest.raises(ProvenzaApprovalRequired) as held:
        await pay("INV-7", 120)
    r = await signer.approve(client, approver_token, held.value.action_id, content_hash(
        {"invoice": "INV-7", "amount": 120}), state_sha256=content_hash({"invoice_status": "open"}))
    assert r.status_code == 200, r.text
    ledger["INV-7"] = "paid"
    with pytest.raises(ProvenzaApprovalRequired) as again:
        await pay("INV-7", 120)
    assert again.value.reason_code == "approval.state_changed" and paid == []
    decided = await agent.aapproval(held.value.action_id)
    assert decided["void_reason"] == "state_changed" and decided["redeemable_until"] is None
    await agent.aclose()
