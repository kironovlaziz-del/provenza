"""
Approval vs state (app/pvp/approvals.py): a call can come with the state it
depends on (a balance, a record's version). The person approves the call in
exactly that state - its hash is in the signed approval - and the repeat runs
only in the same state; in another one the approval is void and the call
waits for a person again, noting that the state changed.
"""

import copy
import importlib.util
import json
import secrets
import time
from pathlib import Path

import pytest
from sqlalchemy import select

from app.core.agent_signing import content_hash, sign_payload
from app.models.agent_action import ActionCheck
from app.models.approval import AgentActionApproval
from app.pvp.model import MAX_STATE_BYTES, PVPAction, PVPActionRequest
from tests import signer
from tests.conftest import auth_headers
from tests.delegation_helpers import action_record_body
from tests.test_signed_approvals import TOOL, _agent, _gate

ROOT = Path(__file__).resolve().parents[2]
A = "/api/v1/agents"

_spec = importlib.util.spec_from_file_location("provenza_audit_tool_state", ROOT / "tools" / "provenza_audit.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

INP = {"invoice": "INV-7", "amount": 120}
S1 = {"balance": 500, "invoice_status": "open"}
S2 = {"balance": 500, "invoice_status": "paid"}


def K(agent):
    return {"X-Agent-Key": agent["api_key"]}


def _body(agent, inp, state=None, *, sign_state="same"):
    """A check signed by the agent itself, as the SDKs sign it; sign_state lets
    a test sign another state than it sends."""
    body = {"agent_id": agent["id"], "tool_name": TOOL, "input": inp, "nonce": secrets.token_hex(16),
            "issued_at": int(time.time())}
    if state is not None:
        body["state"] = state
    signed = dict(body, state=state if sign_state == "same" else sign_state)
    if signed["state"] is None:
        signed.pop("state")
    body["signature"] = sign_payload(PVPActionRequest(**signed).signed_payload(), agent["private_key"])
    return body


async def _check(client, agent, inp, state=None):
    r = await client.post(f"{A}/actions/check", json=_body(agent, inp, state), headers=K(agent))
    assert r.status_code == 200, r.text
    return r.json()


async def _record(client, agent, check_id, inp, output=None):
    r = await client.post(f"{A}/actions/record", json=action_record_body(agent, check_id, TOOL, inp, output=output),
                          headers=K(agent))
    assert r.status_code == 200, r.text
    return r.json()


async def _held(client, admin_token, state=S1):
    await _gate(client, admin_token)
    agent = await _agent(client, admin_token)
    chk = await _check(client, agent, INP, state)
    assert chk["decision"] == "pending_approval"
    held = await _record(client, agent, chk["check_id"], INP)
    return agent, held["id"]


async def _approve(client, approver_token, action_id, state=S1):
    return await signer.approve(client, approver_token, action_id, content_hash(INP),
                                state_sha256=None if state is None else content_hash(state))


async def _approval(db_session, action_id):
    db_session.expire_all()
    return (await db_session.execute(select(AgentActionApproval).where(
        AgentActionApproval.action_id == action_id))).scalar_one()


class TestTheRequest:
    def test_the_state_hash_is_signed_only_when_there_is_a_state(self):
        base = dict(agent_id=1, tool_name="t", input={"a": 1}, nonce="n" * 16, issued_at=1)
        assert "state_sha256" not in PVPActionRequest(**base).signed_payload()
        p = PVPActionRequest(**base, state=S1).signed_payload()
        assert p["state_sha256"] == content_hash(S1)
        # an empty state is a state
        assert PVPActionRequest(**base, state={}).signed_payload()["state_sha256"] == content_hash({})

    def test_the_state_is_small_and_finite(self):
        base = dict(agent_id=1, tool_name="t")
        with pytest.raises(ValueError, match="non-finite"):
            PVPActionRequest(**base, state={"x": float("nan")})
        with pytest.raises(ValueError, match="bytes"):
            PVPActionRequest(**base, state={"x": "a" * MAX_STATE_BYTES})
        PVPActionRequest(**base, state={"x": "a" * 100})

    @pytest.mark.asyncio
    async def test_the_signature_covers_the_state(self, client, admin_token):
        agent = await _agent(client, admin_token)
        r = await client.post(f"{A}/actions/check", json=_body(agent, INP, S2, sign_state=S1), headers=K(agent))
        assert r.status_code == 401 and r.json()["detail"] == "action.invalid_signature"
        # nor can a state be added to a request signed without one
        r = await client.post(f"{A}/actions/check", json=_body(agent, INP, S1, sign_state=None), headers=K(agent))
        assert r.status_code == 401 and r.json()["detail"] == "action.invalid_signature"
        r = await client.post(f"{A}/actions/check", json=_body(agent, INP, S1), headers=K(agent))
        assert r.status_code == 200 and r.json()["state_sha256"] == content_hash(S1), r.text

    @pytest.mark.asyncio
    async def test_a_state_too_big_is_refused(self, client, admin_token):
        agent = await _agent(client, admin_token)
        r = await client.post(f"{A}/actions/check", json={
            "agent_id": agent["id"], "tool_name": TOOL, "input": INP, "state": {"x": "a" * MAX_STATE_BYTES}},
            headers=auth_headers(admin_token))
        assert r.status_code == 422


class TestApproval:
    @pytest.mark.asyncio
    async def test_the_person_sees_and_signs_the_state(self, client, admin_token, approver_token, db_session):
        _, action_id = await _held(client, admin_token)
        await signer.signer(client, approver_token)
        packet = (await client.get(f"{A}/actions/{action_id}/review", headers=auth_headers(approver_token))).json()
        assert packet["state"] == {"sha256": content_hash(S1), "by": "agent", "values": S1}
        st = (await client.post(f"{A}/actions/{action_id}/statement", json={"decision": "approved"},
                                headers=auth_headers(approver_token))).json()["statement"]
        assert st["state_sha256"] == content_hash(S1)
        # an approval sent without the state the person saw - or with another - is refused
        r = await signer.approve(client, approver_token, action_id, content_hash(INP))
        assert r.status_code == 409 and "state" in r.json()["detail"]
        r = await _approve(client, approver_token, action_id, S2)
        assert r.status_code == 409
        r = await _approve(client, approver_token, action_id)
        assert r.status_code == 200, r.text
        row = await _approval(db_session, action_id)
        assert row.state_sha256 == content_hash(S1) and row.signed["statement"]["state_sha256"] == row.state_sha256

    @pytest.mark.asyncio
    async def test_the_repeat_in_the_same_state_runs_once(self, client, admin_token, approver_token):
        agent, action_id = await _held(client, admin_token)
        assert (await _approve(client, approver_token, action_id)).status_code == 200
        chk = await _check(client, agent, INP, S1)
        assert (chk["decision"], chk["reason_code"]) == ("allowed", "approval.granted")
        assert chk["state_sha256"] == content_hash(S1)
        # the permit names the state: a tool that reads it itself compares
        claims = json.loads(_unb64(chk["permit"].split(".")[1]))
        assert claims["sth"] == content_hash(S1)
        assert (await _check(client, agent, INP, S1))["decision"] == "pending_approval"

    @pytest.mark.asyncio
    async def test_in_another_state_the_approval_is_void_and_a_person_decides_again(
            self, client, admin_token, approver_token, db_session):
        agent, action_id = await _held(client, admin_token)
        assert (await _approve(client, approver_token, action_id)).status_code == 200
        chk = await _check(client, agent, INP, S2)
        assert (chk["decision"], chk["reason_code"]) == ("pending_approval", "approval.state_changed")
        assert "state changed since a person approved" in chk["reason"]
        row = await _approval(db_session, action_id)
        assert (row.void_reason, row.redeemed_at) == ("state_changed", None) and row.voided_at is not None
        # void for good: the state coming back releases nothing
        assert (await _check(client, agent, INP, S1))["decision"] == "pending_approval"
        state = (await client.get(f"{A}/actions/{action_id}/decision", headers=K(agent))).json()
        assert (state["void_reason"], state["redeemable_until"], state["used"]) == ("state_changed", None, False)
        # the new request waits for a person, in the new state
        held = await _record(client, agent, chk["check_id"], INP)
        packet = (await client.get(f"{A}/actions/{held['id']}/review", headers=auth_headers(approver_token))).json()
        assert packet["state"]["values"] == S2 and "state changed" in packet["action"]["reason"]

    @pytest.mark.asyncio
    async def test_an_approval_with_a_state_does_not_run_a_call_without_one(self, client, admin_token,
                                                                             approver_token, db_session):
        agent, action_id = await _held(client, admin_token)
        assert (await _approve(client, approver_token, action_id)).status_code == 200
        chk = await _check(client, agent, INP)
        assert (chk["decision"], chk["reason_code"]) == ("pending_approval", "approval.state_changed")
        assert (await _approval(db_session, action_id)).void_reason == "state_changed"

    @pytest.mark.asyncio
    async def test_nor_one_without_a_state_a_call_with_one(self, client, admin_token, approver_token, db_session):
        agent, action_id = await _held(client, admin_token, state=None)
        assert (await _approve(client, approver_token, action_id, None)).status_code == 200
        row = await _approval(db_session, action_id)
        assert row.state_sha256 is None and "state_sha256" not in row.signed["statement"]
        chk = await _check(client, agent, INP, S1)
        assert chk["reason_code"] == "approval.state_changed"

    @pytest.mark.asyncio
    async def test_calls_without_a_state_work_as_before(self, client, admin_token, approver_token):
        agent, action_id = await _held(client, admin_token, state=None)
        assert (await _approve(client, approver_token, action_id, None)).status_code == 200
        chk = await _check(client, agent, INP)
        assert chk["decision"] == "allowed" and chk["state_sha256"] is None
        assert "sth" not in json.loads(_unb64(chk["permit"].split(".")[1]))

    @pytest.mark.asyncio
    async def test_other_arguments_void_nothing(self, client, admin_token, approver_token, db_session):
        agent, action_id = await _held(client, admin_token)
        assert (await _approve(client, approver_token, action_id)).status_code == 200
        chk = await _check(client, agent, dict(INP, amount=121), S2)
        assert (chk["decision"], chk["reason_code"]) == ("pending_approval", "approval.required")
        assert (await _approval(db_session, action_id)).void_reason is None
        assert (await _check(client, agent, INP, S1))["decision"] == "allowed"


class TestEvidence:
    @pytest.mark.asyncio
    async def test_the_receipt_names_the_state_and_verifies_offline(self, client, admin_token, approver_token):
        agent, action_id = await _held(client, admin_token)
        assert (await _approve(client, approver_token, action_id)).status_code == 200
        chk = await _check(client, agent, INP, S1)
        ran = await _record(client, agent, chk["check_id"], INP, output={"ok": True})
        receipt = (await client.get(f"/api/v1/pvp/receipts/{ran['id']}", headers=auth_headers(admin_token))).json()
        action = receipt["action"]
        assert action["state"] == {"sha256": content_hash(S1), "by": "agent"}
        assert action["requested"]["payload"]["state_sha256"] == content_hash(S1)
        assert receipt["approval"]["statement"]["state_sha256"] == content_hash(S1)
        assert PVPAction.model_validate(action).problems() == []
        tool.check_receipt(receipt)

        def broken(change, match):
            doc = copy.deepcopy(receipt)
            change(doc)
            with pytest.raises(tool.Fail, match=match):
                tool.check_receipt(doc)

        # an approval of the call in another state
        broken(lambda d: d["approval"]["statement"].update(state_sha256="0" * 64), "another state")
        # evidence that names another state than the agent signed
        broken(lambda d: d["action"].update(state={"sha256": "0" * 64, "by": "agent"}),
               "altered|another state|differs")
        broken(lambda d: d["action"].update(state={"sha256": "0" * 64}), "altered|not a state reference")

    @pytest.mark.asyncio
    async def test_evidence_without_a_state_keeps_its_form(self, client, admin_token):
        agent = await _agent(client, admin_token)
        chk = await _check(client, agent, INP)
        ran = await _record(client, agent, chk["check_id"], INP, output={"ok": True})
        receipt = (await client.get(f"/api/v1/pvp/receipts/{ran['id']}", headers=auth_headers(admin_token))).json()
        assert "state" not in receipt["action"]
        assert "state_sha256" not in receipt["action"]["requested"]["payload"]

    @pytest.mark.asyncio
    async def test_the_values_are_content_erased_with_it(self, client, admin_token, db_session):
        from datetime import datetime, timedelta, timezone

        from app.services import telemetry_retention

        agent = await _agent(client, admin_token)
        chk = await _check(client, agent, INP, S1)
        row = (await db_session.execute(select(ActionCheck).where(ActionCheck.token == chk["check_id"]))).scalar_one()
        assert row.state == S1
        await telemetry_retention.purge(db_session, row.org_id, datetime.now(timezone.utc) + timedelta(days=2),
                                        None, 1)
        await db_session.commit()
        db_session.expire_all()
        row = (await db_session.execute(select(ActionCheck).where(ActionCheck.token == chk["check_id"]))).scalar_one()
        assert row.state is None and row.state_sha256 == content_hash(S1)


def _unb64(text: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
