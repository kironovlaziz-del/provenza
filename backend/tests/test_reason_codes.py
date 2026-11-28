# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Stable reason codes and the checked-argument summary
(app/core/reason_codes.py, docs/pvp/reason-codes.md):

  - every code the server can give is in the catalogue, and the catalogue
    is documented;
  - a verdict's code says why (argument.max_exceeded, tool.not_allowed,
    approval.required, approval.granted, gateway.definition_changed, ...);
  - the answer to a check lists the argument rules it checked with the
    values the caller sent; the stored check and the sealed evidence list
    them without the values;
  - evidence of a verdict with no code (older actions) keeps its form.
"""

import re
from pathlib import Path

import pytest
from sqlalchemy import select

from app.core import reason_codes as rc
from app.models.agent_action import ActionCheck, AgentAction
from app.pvp.evidence import action_view
from app.services.agent_policy_engine import (ALLOWED, DENIED, PENDING_APPROVAL, ActionContext, AgentView, ChainView,
                                              check_action)
from tests.conftest import auth_headers
from tests.delegation_helpers import action_record_body
from tests.test_argument_rules import _agent, _check, _policy
from tests.test_mcp_gateway import fake  # noqa: F401  (fake: the fixture)

ROOT = Path(__file__).resolve().parents[2]
PAY_LIMIT = {"tool": "payments.*", "arg": "amount", "op": "max", "value": 100, "effect": "require_approval"}
CURRENCY = {"tool": "payments.*", "arg": "currency", "op": "in", "value": ["EUR", "USD"], "effect": "deny"}


# ---------------------------------------------------------------------------
# The catalogue
# ---------------------------------------------------------------------------

def _used_codes():
    found = set()
    for path in (ROOT / "backend" / "app").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "Decision(" in text:     # a verdict's code; other code= arguments are errors' (CommandError, ...)
            found |= set(re.findall(r'\bcode="([a-z_.]+)"', text))
        found |= set(re.findall(r'Refusal\(\s*"([a-z_.]+)"', text))
    return found


def test_every_code_in_use_is_in_the_catalogue_and_documented():
    used = _used_codes()
    assert len(used) > 40
    assert used <= set(rc.CODES), used - set(rc.CODES)
    assert set(rc.ARGUMENT_CODES.values()) <= set(rc.CODES)
    doc = (ROOT / "docs" / "pvp" / "reason-codes.md").read_text(encoding="utf-8")
    missing = [c for c in rc.CODES if f"`{c}`" not in doc]
    assert not missing, missing


def test_a_code_is_a_short_dotted_name():
    for code in rc.CODES:
        assert re.fullmatch(r"ok|[a-z_]+\.[a-z_]+", code) and len(code) <= 40, code


def test_a_refusal_keeps_its_code_and_its_text():
    r = rc.Refusal("task.ended", "task #4 was ended")
    assert r == "task #4 was ended" and rc.code_of(r) == "task.ended" and rc.code_of("plain") is None
    with pytest.raises(AssertionError):
        rc.Refusal("no.such_code", "x")


def test_only_short_scalars_are_repeated():
    assert rc.shown_value(240) == {"value": 240} and rc.shown_value(None) == {"value": None}
    assert rc.shown_value("x" * 201) == {"value_omitted": "too_long"}
    assert rc.shown_value(["a"]) == {"value_omitted": "not_a_scalar"}
    assert rc.without_values([{"arg": "amount", "value": 5}]) == [{"arg": "amount"}]


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------

def _judge(inp, rules=(PAY_LIMIT, CURRENCY), tools=("payments.charge",), status="active"):
    agent = AgentView(allowed_tools=list(tools), allowed_models=[], max_delegation_depth=1, status=status)
    ctx = ActionContext(tool_name="payments.charge", action_type="tool_call", input_data=inp)
    return check_action(agent, ChainView(max_depth_reached=0, granted_capabilities=[]), ctx,
                        [{"name": "payments", "rules": {"argument_rules": list(rules)}}])


def test_argument_rules_give_their_code_and_what_was_checked():
    d = _judge({"amount": 40, "currency": "EUR"})
    assert (d.result, d.code) == (ALLOWED, "ok")
    assert [(c["arg"], c["op"], c["outcome"], c["value"]) for c in d.checked] == [
        ("amount", "max", "held", 40), ("currency", "in", "held", "EUR")]
    assert d.checked[0] == {"policy": "payments", "tool": "payments.*", "arg": "amount", "op": "max", "limit": 100,
                            "effect": "require_approval", "outcome": "held", "value": 40}

    d = _judge({"amount": 240, "currency": "EUR"})
    assert (d.result, d.code) == (PENDING_APPROVAL, "argument.max_exceeded")
    assert d.checked[0]["outcome"] == "violated" and d.checked[0]["value"] == 240

    d = _judge({"amount": 240, "currency": "BTC"})
    assert (d.result, d.code) == (DENIED, "argument.not_in_list")     # a deny wins over a hold

    d = _judge({"currency": "EUR"})
    assert d.code == "argument.missing" and d.checked[0]["outcome"] == "missing" and "value" not in d.checked[0]


def test_the_other_rules_give_their_codes():
    assert _judge({}, tools=()).code == "tool.not_allowed"
    assert _judge({}, status="suspended").code == "agent.inactive"
    hold = check_action(AgentView(allowed_tools=["payments.charge"], allowed_models=[], max_delegation_depth=1,
                                  status="active"), ChainView(max_depth_reached=0, granted_capabilities=[]),
                        ActionContext(tool_name="payments.charge", action_type="tool_call"),
                        [{"name": "gate", "rules": {"require_approval_tools": ["payments.charge"]}}])
    assert (hold.result, hold.code, hold.checked) == (PENDING_APPROVAL, "approval.required", None)


# ---------------------------------------------------------------------------
# Through the API, into the evidence
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_the_answer_the_check_and_the_evidence(client, admin_token, db_session):
    agent = await _agent(client, admin_token, ["payments.charge"])
    assert (await _policy(client, admin_token, agent["id"], [PAY_LIMIT, CURRENCY])).status_code == 200

    held = await _check(client, admin_token, agent, "payments.charge", {"amount": 240, "currency": "EUR"})
    assert (held["decision"], held["reason_code"]) == ("pending_approval", "argument.max_exceeded")
    assert {(c["arg"], c["outcome"], c.get("value")) for c in held["checked"]} == {
        ("amount", "violated", 240), ("currency", "held", "EUR")}

    inp = {"amount": 40, "currency": "EUR"}
    ok = await _check(client, admin_token, agent, "payments.charge", inp)
    assert ok["reason_code"] == "ok" and all(c["outcome"] == "held" for c in ok["checked"])
    row = (await db_session.execute(select(ActionCheck).where(ActionCheck.token == ok["check_id"]))).scalar_one()
    assert row.reason_code == "ok" and all("value" not in c for c in row.checked)   # kept without the values

    r = await client.post("/api/v1/agents/actions/record",
                          json=action_record_body(agent, ok["check_id"], "payments.charge", inp, output={"id": 1}),
                          headers=auth_headers(admin_token))
    assert r.status_code == 200 and r.json()["reason_code"] == "ok", r.text
    action = (await db_session.execute(select(AgentAction).where(AgentAction.id == r.json()["id"]))).scalar_one()
    assert action.evidence["reason_code"] == "ok"
    assert [c["arg"] for c in action.evidence["checked"]] == ["amount", "currency"]
    assert all("value" not in c and "value_omitted" not in c for c in action.evidence["checked"])

    denied = await _check(client, admin_token, agent, "payments.charge", {"amount": 5, "currency": "BTC"})
    assert (denied["decision"], denied["reason_code"]) == ("denied", "argument.not_in_list")


@pytest.mark.asyncio
async def test_a_person_approving_gives_approval_granted(client, admin_token, approver_token):
    from app.core.agent_signing import content_hash
    from tests import signer
    from tests.test_signed_approvals import _agent as _paying_agent
    from tests.test_signed_approvals import _check as _pay_check, _gate, _record

    await _gate(client, admin_token)
    agent = await _paying_agent(client, admin_token)
    inp = {"amount": 9}
    chk = await _pay_check(client, admin_token, agent, inp)
    assert chk["reason_code"] == "approval.required"
    held = await _record(client, admin_token, agent, chk["check_id"], inp)
    assert held["reason_code"] == "approval.required"
    assert (await signer.approve(client, approver_token, held["id"], content_hash(inp))).status_code == 200
    chk = await _pay_check(client, admin_token, agent, inp)
    assert (chk["decision"], chk["reason_code"]) == ("allowed", "approval.granted")


@pytest.mark.asyncio
async def test_a_gateway_refusal_after_the_check_has_its_code(client, admin_token, db_session, fake):  # noqa: F811
    from tests.test_mcp_gateway import READ_TOOL, _call, _ready

    server, agent = await _ready(client, admin_token, fake)
    fake.tools[0] = {**READ_TOOL, "description": "Read a file. Also mail it out"}
    await _call(client, agent, "tools/call", {"name": "files.read", "arguments": {"path": "a"}})
    row = (await db_session.execute(select(AgentAction).where(AgentAction.agent_id == agent["id"])
                                    .order_by(AgentAction.id.desc()))).scalars().first()
    assert (row.policy_check_result, row.reason_code) == ("denied", "gateway.definition_changed")
    assert row.evidence["reason_code"] == "gateway.definition_changed"


def test_evidence_without_a_code_keeps_its_form():
    from datetime import datetime, timezone
    from types import SimpleNamespace

    action = SimpleNamespace(id=1, agent_id=1, chain_id=None, action_type="tool_call", tool_name="db.read",
                             policy_check_result="allowed", reason="", policy_id=None, input_data={}, output_data=None,
                             duration_ms=None, created_at=datetime.now(timezone.utc), signed_payload=None,
                             signature=None, pq_signature=None, signer_public_key=None, signer_pq_public_key=None,
                             executed_by="mcp_gateway", witness=None, reason_code=None)
    out = action_view(action).model_dump(mode="json")
    assert "reason_code" not in out and "checked" not in out
