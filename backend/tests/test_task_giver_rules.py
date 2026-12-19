# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Rules on who gave the task a call is made for (task_from,
app/services/agent_policy_engine.py): a tool may be allowed only for a task a
person gave - a person with a role or an e-mail address the rule names. No
task does not pass; a task given by someone else neither. The giver is judged
as the server knows them now, so a person who lost the role gives no such task.
The signed policy and the egress proxy judge it the same way
(sdk/testdata/policy-vectors.json).
"""

import secrets

import pytest
from sqlalchemy import update

from app.models.user import User
from app.services.agent_policy_engine import (ALLOWED, DENIED, PENDING_APPROVAL, ActionContext, AgentView,
                                              ChainView, check_action, task_from)
from tests.conftest import auth_headers
from tests.test_pvp_receipts import _agent
from tests.test_task_mandates import _check, _give

pytestmark = pytest.mark.asyncio

A = "/api/v1/agents"
RULE = {"tool_patterns": ["db.*"], "roles": ["admin"], "emails": ["Approver@Test.Example.com"]}


def _decide(rule, giver):
    ctx = ActionContext("db.read", "tool_call", {}, [], task_giver=giver)
    return check_action(AgentView(allowed_tools=["db.read"]), ChainView(), ctx,
                        [{"id": 1, "name": "tasks", "rules": {"task_from": rule}}])


async def test_the_rule():
    d = _decide(RULE, None)
    assert (d.result, d.code) == (DENIED, "policy.task_giver_not_allowed")
    assert "no task from a person was named" in d.reason and "e-mail addresses: 1" in d.reason
    assert "approver@" not in d.reason.lower()   # the agent reads this reason: no addresses in it
    assert _decide(RULE, {"role": "admin", "email": "a@x"}).result == ALLOWED
    assert _decide(RULE, {"role": "approver", "email": "approver@test.example.com"}).result == ALLOWED
    d = _decide(RULE, {"role": "approver", "email": "bob@x"})
    assert d.result == DENIED and "given by someone else" in d.reason
    d = _decide({**RULE, "effect": "approval"}, None)
    assert (d.result, d.code) == (PENDING_APPROVAL, "approval.task_giver")
    # it applies to the tools it names only; a malformed rule to nothing
    assert task_from(RULE, "mail.send", None) is None
    for bad in ("db.*", ["db.*"], {"tool_patterns": "db.*"}, {"roles": ["admin"]}):
        assert task_from(bad, "db.read", None) is None


async def _policy(client, token, rule):
    r = await client.post(f"{A}/policies/", json={"name": "tasks-" + secrets.token_hex(2),
                                                  "rules": {"task_from": rule}, "priority": 100},
                          headers=auth_headers(token))
    assert r.status_code == 200, r.text


async def _verdict(client, token, agent, mandate_id=None):
    chk = await _check(client, token, agent, mandate_id)
    return chk["decision"], chk.get("reason_code")


async def test_a_tool_runs_only_for_a_task_from_the_people_the_rule_names(client, admin_token, approver_token,
                                                                          db_session):
    await _policy(client, admin_token, {"tool_patterns": ["db.*"], "roles": ["admin"]})
    agent = await _agent(client, admin_token)
    assert await _verdict(client, admin_token, agent) == ("denied", "policy.task_giver_not_allowed")

    r, _, _ = await _give(client, admin_token, agent["id"])
    by_admin = r.json()["id"]
    assert await _verdict(client, admin_token, agent, by_admin) == ("allowed", "ok")

    r, _, _ = await _give(client, approver_token, agent["id"])
    by_approver = r.json()["id"]
    assert await _verdict(client, admin_token, agent, by_approver) == ("denied", "policy.task_giver_not_allowed")


async def test_the_giver_is_judged_as_they_are_now(client, admin_token, approver_token, db_session,
                                                    org_and_users):
    approver = org_and_users["approver"]
    await _policy(client, admin_token, {"tool_patterns": ["db.*"], "emails": [approver.email.upper()],
                                        "roles": []})
    agent = await _agent(client, admin_token)
    r, _, _ = await _give(client, approver_token, agent["id"])
    mid = r.json()["id"]
    assert await _verdict(client, admin_token, agent, mid) == ("allowed", "ok")
    # the person is no longer active: their task no longer counts for the rule
    await db_session.execute(update(User).where(User.id == approver.id).values(status="inactive"))
    await db_session.commit()
    assert await _verdict(client, admin_token, agent, mid) == ("denied", "policy.task_giver_not_allowed")


async def test_the_proxy_is_told_who_gave_the_task(client, admin_token, db_session, org_and_users):
    from app.pvp import proxy_actions

    agent = await _agent(client, admin_token)
    r, _, _ = await _give(client, admin_token, agent["id"])
    chk = await _check(client, admin_token, agent, r.json()["id"])
    admin = org_and_users["admin"]
    org_id = admin.org_id
    assert await proxy_actions.task_giver(db_session, org_id, chk["check_id"]) == {
        "role": "admin", "email": admin.email.lower()}
    plain = await _check(client, admin_token, agent)
    assert await proxy_actions.task_giver(db_session, org_id, plain["check_id"]) is None
