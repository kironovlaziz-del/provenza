# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
A stop cuts off what the stopped agent handed on, and what was given to it
before the stop (app/services/agent_rights.py, app/services/task_mandates.py):

  - an agent in the middle of a chain is stopped: the agents it delegated to
    are refused (chain.delegator_inactive), branches that do not pass
    through it keep working;
  - the stop is lifted: the delegation it cut does not come back
    (chain.stopped_since_delegation) - the agent delegates again;
  - a delegated agent that was stopped itself does not get its old grant
    back either;
  - a task given before the agent was last stopped is refused once the stop
    is lifted (task.before_stop); a task given after it works.
"""

import pytest

from app.services.agent_policy_engine import DENIED, ActionContext, AgentView, ChainView, check_action
from tests.conftest import auth_headers
from tests.delegation_helpers import delegation_body
from tests.test_kill_switch import _lift, _stop
from tests.test_pvp_receipts import _agent
from tests.test_task_mandates import _check, _give

pytestmark = pytest.mark.asyncio

A = "/api/v1/agents"


async def _delegate(client, token, frm, to, chain_id=None):
    r = await client.post(f"{A}/{frm['id']}/delegate",
                          json=delegation_body(frm, to["id"], "read the table", ["read"], chain_id=chain_id,
                                               tools=["db.read"]),
                          headers=auth_headers(token))
    return r


async def _chain(client, token):
    """lead -> mid -> leaf, and lead -> side: two branches of one chain."""
    lead, mid, leaf, side = [await _agent(client, token) for _ in range(4)]
    r = await _delegate(client, token, lead, mid)
    assert r.status_code == 200, r.text
    chain_id = r.json()["chain_id"]
    for frm, to in ((mid, leaf), (lead, side)):
        r = await _delegate(client, token, frm, to, chain_id)
        assert r.status_code == 200, r.text
    return chain_id, lead, mid, leaf, side


async def _verdict(client, token, agent, chain_id, mandate_id=None):
    chk = await _check(client, token, agent, mandate_id, chain_id=chain_id)
    return chk["decision"], chk.get("reason_code")


async def test_stopping_the_middle_of_a_chain_cuts_off_what_it_handed_on(client, admin_token):
    chain_id, lead, mid, leaf, side = await _chain(client, admin_token)
    assert await _verdict(client, admin_token, leaf, chain_id) == ("allowed", "ok")

    r = await _stop(client, admin_token, "agent", mid["id"])
    assert r.status_code == 201, r.text
    event = r.json()
    assert event["chains"] == []  # the chain is not mid's: it is not terminated
    assert await _verdict(client, admin_token, leaf, chain_id) == ("denied", "chain.delegator_inactive")
    # the other branch does not pass through mid
    assert await _verdict(client, admin_token, side, chain_id) == ("allowed", "ok")
    assert await _verdict(client, admin_token, lead, chain_id) == ("allowed", "ok")
    # and mid hands on nothing more while it is stopped
    other = await _agent(client, admin_token)
    assert (await _delegate(client, admin_token, mid, other, chain_id)).status_code == 409

    # lifting gives mid back, not the grant it made before the stop
    r = await _lift(client, admin_token, event["id"])
    assert r.status_code == 200, r.text
    assert await _verdict(client, admin_token, leaf, chain_id) == ("denied", "chain.stopped_since_delegation")
    # mid's own grant from lead was made before mid's stop too: it is cut as well
    assert await _verdict(client, admin_token, mid, chain_id) == ("denied", "chain.stopped_since_delegation")
    r = await _delegate(client, admin_token, mid, other, chain_id)
    assert r.status_code == 409 and "chain.stopped_since_delegation" in r.text
    assert await _verdict(client, admin_token, side, chain_id) == ("allowed", "ok")

    # delegated again, after the stop: it works again
    assert (await _delegate(client, admin_token, lead, mid, chain_id)).status_code == 200
    assert await _verdict(client, admin_token, mid, chain_id) == ("allowed", "ok")
    assert await _verdict(client, admin_token, leaf, chain_id) == ("denied", "chain.stopped_since_delegation")
    assert (await _delegate(client, admin_token, mid, leaf, chain_id)).status_code == 200
    assert await _verdict(client, admin_token, leaf, chain_id) == ("allowed", "ok")


async def test_a_stopped_delegate_does_not_get_its_old_grant_back(client, admin_token):
    chain_id, lead, mid, leaf, side = await _chain(client, admin_token)
    r = await _stop(client, admin_token, "agent", leaf["id"])
    assert r.status_code == 201, r.text
    assert (await _verdict(client, admin_token, leaf, chain_id))[0] == "denied"
    assert (await _lift(client, admin_token, r.json()["id"])).status_code == 200
    assert await _verdict(client, admin_token, leaf, chain_id) == ("denied", "chain.stopped_since_delegation")
    # the rest of the chain is untouched
    assert await _verdict(client, admin_token, mid, chain_id) == ("allowed", "ok")
    assert await _verdict(client, admin_token, side, chain_id) == ("allowed", "ok")


async def test_stopping_the_root_still_terminates_its_chains(client, admin_token):
    chain_id, lead, mid, leaf, side = await _chain(client, admin_token)
    r = await _stop(client, admin_token, "agent", lead["id"])
    assert r.status_code == 201 and r.json()["chains"] == [chain_id]
    assert (await _lift(client, admin_token, r.json()["id"])).status_code == 200
    for agent in (lead, mid, leaf, side):
        assert await _verdict(client, admin_token, agent, chain_id) == ("denied", "chain.inactive")


async def test_a_task_given_before_a_stop_does_not_come_back_with_the_lift(client, admin_token):
    agent = await _agent(client, admin_token)
    r, _, _ = await _give(client, admin_token, agent["id"])
    old = r.json()["id"]
    assert await _verdict(client, admin_token, agent, None, old) == ("allowed", "ok")

    r = await _stop(client, admin_token, "agent", agent["id"])
    assert r.status_code == 201, r.text
    assert (await _lift(client, admin_token, r.json()["id"])).status_code == 200
    assert await _verdict(client, admin_token, agent, None, old) == ("denied", "task.before_stop")

    r, _, _ = await _give(client, admin_token, agent["id"])
    assert await _verdict(client, admin_token, agent, None, r.json()["id"]) == ("allowed", "ok")


async def test_the_roots_task_does_not_come_back_for_its_delegates(client, admin_token):
    lead = await _agent(client, admin_token)
    helper = await _agent(client, admin_token)
    r, _, _ = await _give(client, admin_token, lead["id"])
    mid = r.json()["id"]
    r = await _stop(client, admin_token, "agent", lead["id"])
    assert (await _lift(client, admin_token, r.json()["id"])).status_code == 200
    r = await _delegate(client, admin_token, lead, helper)
    assert r.status_code == 200, r.text
    assert await _verdict(client, admin_token, helper, r.json()["chain_id"], mid) == ("denied", "task.before_stop")


async def test_another_agents_stop_does_not_end_a_task(client, admin_token):
    agent = await _agent(client, admin_token)
    other = await _agent(client, admin_token)
    r, _, _ = await _give(client, admin_token, agent["id"])
    mid = r.json()["id"]
    r = await _stop(client, admin_token, "agent", other["id"])
    assert (await _lift(client, admin_token, r.json()["id"])).status_code == 200
    assert await _verdict(client, admin_token, agent, None, mid) == ("allowed", "ok")


async def test_the_engine_refuses_a_grant_that_no_longer_holds():
    agent = AgentView(allowed_tools=["db.read"], status="active")
    ctx = ActionContext("db.read", "tool_call", {}, [])
    for code in ("chain.delegator_inactive", "chain.stopped_since_delegation"):
        d = check_action(agent, ChainView(max_depth_reached=1, blocked=(code, 7)), ctx)
        assert d.result == DENIED and d.code == code and "#7" in d.reason
