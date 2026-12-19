# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Gateways read the state a call depends on themselves (app/pvp/gateway_state.py):

  - an HTTP tool with a state_url: the HTTP tool gateway reads it right before
    the check; the call is held in that state, approved in it, and runs again
    only in it - the agent reports nothing;
  - a state that cannot be read refuses the call (gateway.state_unreadable);
  - for a tool whose credential is sealed, the egress proxy reads it: the plan
    answers state_needed first, nothing is checked or recorded until the proxy
    asks again with what it read;
  - an MCP tool with a state tool (same server, approved, read-only): the MCP
    gateway calls it with the arguments it takes.
"""

import re

import pytest
from sqlalchemy import select

from app.core.agent_signing import content_hash
from app.models.agent_action import ActionCheck, AgentAction
from app.pvp import gateway_state
from tests import signer
from tests.conftest import auth_headers
from tests.test_http_tools import SCHEMA, T, _agent, _call, _tool, api  # noqa: F401  (api: the fixture)
from tests.test_mcp_gateway import (READ_TOOL, SERVERS, WRITE_TOOL, _approve, _server, _sync,
                                    fake)  # noqa: F401  (fake: the fixture)
from tests.test_mcp_gateway import _agent as _mcp_agent
from tests.test_mcp_gateway import _call as _mcp_call

A = "/api/v1/agents"
ARGS = {"id": "c/42", "tier": "gold"}


async def _gate(client, token, tool):
    r = await client.post(f"{A}/policies/", json={"name": "gate-" + tool, "rules": {"require_approval_tools": [tool]},
                                                  "priority": 100}, headers=auth_headers(token))
    assert r.status_code == 200, r.text


def _code(r):
    d = r.json().get("detail")
    return d["code"] if isinstance(d, dict) else d


async def _last_check(db_session):
    db_session.expire_all()
    return (await db_session.execute(select(ActionCheck).order_by(ActionCheck.id.desc()).limit(1))).scalar_one()


class TestTheStateReader:
    def test_a_pointer_picks_the_part_that_counts(self):
        doc = {"invoice": {"status": "open", "a/b": 1, "lines": [{"n": 2}]}}
        assert gateway_state.resolve(doc, "") == doc
        assert gateway_state.resolve(doc, "/invoice/status") == "open"
        assert gateway_state.resolve(doc, "/invoice/a~1b") == 1
        assert gateway_state.resolve(doc, "/invoice/lines/0/n") == 2
        for bad in ("/invoice/x", "/invoice/lines/1", "/invoice/lines/01", "/invoice/status/x"):
            with pytest.raises(gateway_state.StateError):
                gateway_state.resolve(doc, bad)
        assert gateway_state.pointer_problem("status") and not gateway_state.pointer_problem("/status")

    def test_the_state_is_small(self):
        assert gateway_state.wrap("open") == {"value": "open"}
        with pytest.raises(gateway_state.StateError, match="too_large"):
            gateway_state.wrap("x" * 5000)
        assert gateway_state.from_proxy({"value": 1}, None) == ({"value": 1}, None)
        assert gateway_state.from_proxy({"value": 1, "more": 2}, None) == (None, "state.malformed")
        assert gateway_state.from_proxy(None, "state.http_404") == (None, "state.http_404")

    def test_an_answer_is_the_state_only_when_it_is_json_and_ok(self):
        assert gateway_state.from_answer(200, "application/json", b'{"s":"open"}', "/s") == {"value": "open"}
        for code, ctype, raw in ((404, "application/json", b"{}"), (200, "text/html", b"<p>"),
                                 (200, "application/json", b"{bad")):
            with pytest.raises(gateway_state.StateError):
                gateway_state.from_answer(code, ctype, raw, None)


class TestHttpTools:
    @pytest.mark.asyncio
    async def test_the_state_is_pinned_with_the_definition(self, client, admin_token, api):
        plain = await _tool(client, admin_token, api)
        r = await client.patch(f"{T}/{plain['id']}", json={"state_url": api.base + "/customers/{id}",
                                                          "state_pointer": "/customer/tier"},
                               headers=auth_headers(admin_token))
        assert r.status_code == 200, r.text
        assert r.json()["digest"] != plain["digest"] and r.json()["state_pointer"] == "/customer/tier"
        # another origin, a placeholder the schema does not declare, a pointer without a URL: refused
        for body, code in (({"state_url": "https://other.example/c/{id}"}, "http_tool.state_other_origin"),
                           ({"state_url": api.base + "/c/{nope}"}, "http_tool.placeholder_undeclared"),
                           ({"state_url": None, "state_pointer": "/x"}, "http_tool.state_pointer_without_url")):
            r = await client.patch(f"{T}/{plain['id']}", json=body, headers=auth_headers(admin_token))
            assert r.status_code == 422 and _code(r) == code, r.text
        r = await client.patch(f"{T}/{plain['id']}", json={"state_pointer": "tier"}, headers=auth_headers(admin_token))
        assert r.status_code == 422
        # cleared: the digest is the plain one again
        r = await client.patch(f"{T}/{plain['id']}", json={"state_url": None, "state_pointer": None},
                               headers=auth_headers(admin_token))
        assert r.json()["digest"] == plain["digest"]

    @pytest.mark.asyncio
    async def test_the_gateway_reads_the_state_and_the_approval_holds_only_in_it(
            self, client, admin_token, approver_token, db_session, api):
        await _tool(client, admin_token, api, state_url=api.base + "/customers/{id}", state_pointer="/customer/tier")
        await _gate(client, admin_token, "crm.set_tier")
        agent = await _agent(client, admin_token)
        api.reply = (200, {"customer": {"tier": "silver"}})

        held = (await _call(client, agent, args=ARGS)).json()
        assert held["decision"] == "pending_approval", held
        assert [(c["method"], c["path"]) for c in api.calls] == [("GET", "/customers/c%2F42")]
        chk = await _last_check(db_session)
        assert (chk.state, chk.state_by) == ({"value": "silver"}, "http_gateway")
        state_sha = content_hash({"value": "silver"})
        assert chk.state_sha256 == state_sha

        r = await signer.approve(client, approver_token, held["action_id"], content_hash(ARGS), state_sha256=state_sha)
        assert r.status_code == 200, r.text
        out = (await _call(client, agent, args=ARGS)).json()
        assert out["decision"] == "allowed", out
        assert [c["method"] for c in api.calls] == ["GET", "GET", "PATCH"]
        action = await db_session.get(AgentAction, out["action_id"])
        assert action.evidence["state"] == {"sha256": state_sha, "by": "http_gateway"}

        # approved again - and the record changes before the call comes back: held again
        held = (await _call(client, agent, args=ARGS)).json()
        assert held["decision"] == "pending_approval"
        r = await signer.approve(client, approver_token, held["action_id"], content_hash(ARGS), state_sha256=state_sha)
        assert r.status_code == 200, r.text
        api.reply = (200, {"customer": {"tier": "gold"}})
        again = (await _call(client, agent, args=ARGS)).json()
        assert again["decision"] == "pending_approval" and again["reason_code"] == "approval.state_changed", again
        assert [c["method"] for c in api.calls][-1] == "GET"

    @pytest.mark.asyncio
    async def test_a_state_that_cannot_be_read_refuses_the_call(self, client, admin_token, db_session, api):
        await _tool(client, admin_token, api, state_url=api.base + "/customers/{id}")
        agent = await _agent(client, admin_token)
        api.reply = (404, {"detail": "no such customer"})
        out = (await _call(client, agent, args=ARGS)).json()
        assert out["decision"] == "denied" and out["reason_code"] == "gateway.state_unreadable", out
        assert "state.http_404" in out["reason"]
        assert [c["method"] for c in api.calls] == ["GET"]

    @pytest.mark.asyncio
    async def test_no_state_is_read_for_a_call_the_agent_holds_no_right_to(self, client, admin_token, api):
        await _tool(client, admin_token, api, state_url=api.base + "/customers/{id}")
        agent = await _agent(client, admin_token, tools=("crm.other",))
        out = (await _call(client, agent, args=ARGS)).json()
        assert out["decision"] == "denied" and out["reason_code"] == "tool.not_allowed"
        assert api.calls == []

    @pytest.mark.asyncio
    async def test_the_egress_proxy_reads_the_state_of_a_sealed_tool(self, client, admin_token, db_session):
        from app.models.http_tool import HttpTool
        from tests.test_proxy_actions import _call as _proxy_call
        from tests.test_sealed_credentials import P, _proxy

        proxy = await _proxy(client, admin_token)
        r = await client.post(T, json={"name": "crm.set_tier", "method": "PATCH",
                                       "url": "https://crm.example/customers/{id}", "input_schema": SCHEMA,
                                       "state_url": "https://crm.example/customers/{id}/state"},
                              headers=auth_headers(admin_token))
        assert r.status_code == 200, r.text
        row = await db_session.get(HttpTool, r.json()["id"])
        row.credential_source = "sealed"
        await db_session.commit()
        agent = await _agent(client, admin_token)
        body, headers = _proxy_call(client, agent, ARGS)
        h = {**headers, **proxy.headers}
        before = (await db_session.execute(select(ActionCheck.id))).all()

        first = (await client.post(f"{P}/http-tools/plan", json=body, headers=h)).json()
        assert first == {"decision": "state_needed", "state_request": {
            "kind": "http", "url": "https://crm.example/customers/c%2F42/state", "pointer": "",
            "timeout_seconds": 30, "max_bytes": gateway_state.MAX_ANSWER_BYTES,
            "credential": {"object": "http_tool", "id": row.id, "source": "sealed", "header": "Authorization"}}}
        assert (await db_session.execute(select(ActionCheck.id))).all() == before  # nothing checked yet

        # the same signed request, with what the proxy read: judged in that state
        plan = (await client.post(f"{P}/http-tools/plan", json={**body, "proxy_state": {"value": "silver"}},
                                  headers=h)).json()
        assert plan["decision"] == "allowed" and plan["state_sha256"] == content_hash({"value": "silver"}), plan
        chk = await _last_check(db_session)
        assert chk.state_by == "egress_proxy"

        # what it could not read refuses the call
        body, headers = _proxy_call(client, agent, ARGS)
        out = (await client.post(f"{P}/http-tools/plan", json={**body, "proxy_state_error": "state.http_500"},
                                 headers={**headers, **proxy.headers})).json()
        assert out["decision"] == "denied" and out["reason_code"] == "gateway.state_unreadable"
        # an agent cannot hand the proxy a state of its own: its gateway takes no such field
        headers = {"X-Agent-Key": agent["api_key"]}
        body = client._signed({"agent_id": agent["id"], "tool_name": "crm.set_tier", "input": ARGS}, headers)
        r = await client.post(f"{T}/call", json={**body, "proxy_state": {"value": "x"}}, headers=headers)
        assert r.status_code == 422


STATUS_TOOL = {"name": "status", "description": "The state of a file",
               "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
               "annotations": {"readOnlyHint": True}}


async def _state_tool(client, token, server, tool_name, state_tool):
    tools = (await client.get(f"{SERVERS}/{server['id']}/tools", headers=auth_headers(token))).json()
    tool = next(t for t in tools if t["name"] == tool_name)
    return await client.put(f"{SERVERS}/{server['id']}/tools/{tool['id']}/state-tool",
                            json={"state_tool": state_tool}, headers=auth_headers(token))


class TestMcpTools:
    @pytest.mark.asyncio
    async def test_the_mcp_gateway_calls_the_state_tool_and_binds_the_approval(
            self, client, admin_token, approver_token, db_session, fake):
        fake.tools = [dict(READ_TOOL), dict(WRITE_TOOL), dict(STATUS_TOOL)]
        server = await _server(client, admin_token)
        await _sync(client, admin_token, server)
        for name in ("read", "write", "status"):
            await _approve(client, admin_token, server, name)
        # only a read-only tool of the same server reads the state
        r = await _state_tool(client, admin_token, server, "write", "read")
        assert r.status_code == 422 and _code(r) == "mcp.state_tool_unusable"
        assert (await _state_tool(client, admin_token, server, "write", "write")).status_code == 422
        r = await _state_tool(client, admin_token, server, "write", "status")
        assert r.status_code == 200, r.text
        listed = (await client.get(f"{SERVERS}/{server['id']}/tools", headers=auth_headers(admin_token))).json()
        assert next(t for t in listed if t["name"] == "write")["state_tool"] == "status"

        await _gate(client, admin_token, "files.write")
        agent = await _mcp_agent(client, admin_token, tools=("files.write",))
        fake.output = {"content": [], "structuredContent": {"version": 3}}
        args = {"path": "a.txt", "text": "hello"}
        r = await _mcp_call(client, agent, "tools/call", {"name": "files.write", "arguments": args})
        text = r.json()["result"]["content"][0]["text"]
        assert "needs a human approval" in text, text
        action_id = int(re.search(r"action #(\d+)", text).group(1))
        calls = [b for _, b in fake.requests if b["method"] == "tools/call"]
        assert calls[-1]["params"] == {"name": "status", "arguments": {"path": "a.txt"}}
        chk = await _last_check(db_session)
        state_sha = content_hash({"value": {"version": 3}})
        assert (chk.state_by, chk.state_sha256) == ("mcp_gateway", state_sha)

        r = await signer.approve(client, approver_token, action_id, content_hash(args), state_sha256=state_sha)
        assert r.status_code == 200, r.text
        r = await _mcp_call(client, agent, "tools/call", {"name": "files.write", "arguments": args})
        assert "isError" not in r.json()["result"], r.json()
        calls = [b["params"]["name"] for _, b in fake.requests if b["method"] == "tools/call"]
        assert calls[-2:] == ["status", "write"]

        # a state the tool cannot give refuses the call
        fake.output = {"content": [{"type": "text", "text": "gone"}], "isError": True}
        r = await _mcp_call(client, agent, "tools/call", {"name": "files.write", "arguments": args})
        assert "could not be read (state.tool_error)" in r.json()["result"]["content"][0]["text"]

    @pytest.mark.asyncio
    async def test_the_egress_proxy_calls_the_state_tool_of_a_sealed_server(self, client, admin_token, db_session):
        from app.models.mcp import MCPServer, MCPTool
        from app.pvp.mcp_gateway import definition_of, digest_of
        from tests.test_sealed_credentials import P, _proxy

        proxy = await _proxy(client, admin_token)
        created = (await client.post(SERVERS, json={"slug": "orders", "name": "Orders",
                                                    "url": "https://mcp.example/mcp"},
                                     headers=auth_headers(admin_token))).json()
        row = await db_session.get(MCPServer, created["id"])
        row.credential_source = "sealed"
        await db_session.commit()
        lookup = {"name": "cancel", "description": "Cancel an order", "inputSchema": {"type": "object"}}
        r = await client.post(f"{P}/mcp/sync", json={"server_id": row.id, "tools": [lookup, STATUS_TOOL]},
                              headers=proxy.headers)
        assert r.status_code == 200, r.text
        for t in (await db_session.execute(select(MCPTool).where(MCPTool.server_id == row.id))).scalars():
            assert (await client.post(f"{SERVERS}/{row.id}/tools/{t.id}/approve",
                                      headers=auth_headers(admin_token))).status_code == 200
        assert (await _state_tool(client, admin_token, created, "cancel", "status")).status_code == 200
        agent = await _mcp_agent(client, admin_token, tools=("orders.cancel",))
        h = {**proxy.headers, "X-Agent-Key": agent["api_key"]}
        live = digest_of(definition_of(lookup))
        call = {"name": "orders.cancel", "arguments": {"path": "o/7", "why": "late"}, "live_digest": live}

        first = (await client.post(f"{P}/mcp/plan", json=call, headers=h)).json()
        assert first == {"decision": "state_needed", "state_request": {
            "kind": "mcp", "name": "status", "arguments": {"path": "o/7"},
            "input_schema": STATUS_TOOL["inputSchema"]}}
        plan = (await client.post(f"{P}/mcp/plan", json={**call, "state": {"value": {"version": 1}}}, headers=h)).json()
        assert plan["decision"] == "allowed" and plan["state_sha256"] == content_hash({"value": {"version": 1}})
        assert (await _last_check(db_session)).state_by == "egress_proxy"
        out = (await client.post(f"{P}/mcp/plan", json={**call, "state_error": "state.tool_error"}, headers=h)).json()
        assert out["decision"] == "refused" and "could not be read" in out["result"]["content"][0]["text"]
