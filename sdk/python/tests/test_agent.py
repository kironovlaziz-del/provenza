# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The SDK against an in-memory Provenza (httpx.MockTransport) that verifies
signatures for real. backend/tests/test_sdk_python.py runs the SDK against the
actual server.
"""

import json
import os
import stat
import warnings

import httpx
import pytest

from provenza import (Agent, ProvenzaApprovalRequired, ProvenzaConfigError, ProvenzaDenied, ProvenzaError, ProvenzaUnavailable,
                      ProvenzaWarning)
from provenza import identity as ids
from provenza.audit_log import verify
from provenza.crypto import content_hash
from tests.conftest import SERVER

# ---------------------------------------------------------------------------
# identity
# ---------------------------------------------------------------------------

class TestIdentity:
    def test_enrolls_once_and_keeps_keys_private(self, agent, server, tmp_path):
        path = tmp_path / "id.json"
        assert agent.agent_id == 42 and server.public_key == agent.identity.keys.public_key
        if os.name == "posix":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
        again = Agent("billing-bot", server_url=SERVER, identity_path=str(path),
                      transport=httpx.MockTransport(server.handle))   # no token needed any more
        assert again.fingerprint == agent.fingerprint

    def test_cli_and_sdk_share_the_file_format(self, agent, tmp_path):
        data = json.loads((tmp_path / "id.json").read_text())
        assert {"server", "agent_id", "api_key", "private_key", "public_key", "pq_private_key", "pq_public_key",
                "key_fingerprint"} <= set(data)

    def test_identity_is_never_sent_to_another_server(self, agent, server, tmp_path):
        with pytest.raises(ProvenzaConfigError, match="belongs to"):
            Agent("billing-bot", server_url="https://evil.test", identity_path=str(tmp_path / "id.json"),
                  transport=httpx.MockTransport(server.handle))

    def test_connected_without_enrollment_needs_a_token(self, tmp_path):
        with pytest.raises(ProvenzaConfigError, match="not enrolled"):
            Agent("x", server_url=SERVER, identity_path=str(tmp_path / "none.json"))

    @pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
    def test_a_world_readable_identity_is_refused(self, agent, tmp_path):
        path = tmp_path / "id.json"
        os.chmod(path, 0o644)
        with pytest.raises(ProvenzaConfigError, match="readable by other users"):
            ids.load(path)


# ---------------------------------------------------------------------------
# governed tool calls
# ---------------------------------------------------------------------------

class TestTools:
    def test_allowed_call_runs_and_is_recorded_signed(self, agent, server):
        calls = []

        @agent.tool(name="db.read")
        def read(query: str, limit: int = 10):
            calls.append(query)
            return {"rows": 3}

        assert read("select 1") == {"rows": 3} and calls == ["select 1"]
        check = next(iter(server.checks.values()))
        assert check["tool_name"] == "db.read" and check["input"] == {"query": "select 1", "limit": 10}
        assert server.records[0]["output"] == {"rows": 3}   # the fake verified the signature

    def test_denied_call_does_not_run_and_the_attempt_is_recorded(self, agent, server):
        server.verdicts["stripe.charge"] = "denied"
        ran = []

        @agent.tool(name="stripe.charge")
        def charge(amount: int):
            ran.append(amount)

        with pytest.raises(ProvenzaDenied) as exc:
            charge(100)
        assert isinstance(exc.value, PermissionError) and exc.value.action_id == 1
        assert ran == [] and server.records[0]["output"] is None
        # the server's stable code, and the rule that refused, for a gate to match on
        assert exc.value.reason_code == "argument.max_exceeded"
        assert exc.value.checked[0]["arg"] == "amount" and exc.value.checked[0]["outcome"] == "violated"

    def test_pending_approval_raises_its_own_error(self, agent, server):
        server.verdicts["email.send"] = "pending_approval"

        @agent.tool(name="email.send")
        def send(to: str):
            raise AssertionError("must not run")

        with pytest.raises(ProvenzaApprovalRequired) as exc:
            send("a@b.c")
        assert exc.value.reason_code == "approval.required" and exc.value.checked is None

    def test_a_failing_tool_is_recorded_without_its_message(self, agent, server):
        @agent.tool(name="db.read")
        def read():
            raise ValueError("secret connection string")

        with pytest.raises(ValueError):
            read()
        assert server.records[0]["output"] == {"error": "ValueError"}

    def test_fail_closed_when_the_server_is_down(self, agent, server):
        server.down.add("/agents/actions/check")
        ran = []

        @agent.tool(name="db.read")
        def read():
            ran.append(1)

        with pytest.raises(ProvenzaUnavailable):
            read()
        assert ran == []
        last = list(agent.audit_log.entries())[-1]
        assert last["status"] == "unavailable" and last["tool"] == "db.read" and "output_sha256" not in last
        assert verify(agent.audit_log.path, agent.identity.keys.public_key) == []

    def test_fail_mode_per_tool(self, agent, server):
        """The tool's own setting first, then fail_closed_tools, then
        fail_open_tools, then the agent's; closed wins over open."""
        server.down.add("/agents/actions/check")
        agent.fail_open_tools = ("search.*", "docs.read")
        agent.fail_closed_tools = ("*.delete", "search.admin")

        def outcome(name, **kw):
            @agent.tool(name=name, **kw)
            def t():
                return "ran"
            with warnings.catch_warnings(record=True) as seen:
                warnings.simplefilter("always")
                try:
                    out = t()
                except ProvenzaUnavailable:
                    return "refused"
            assert any(issubclass(w.category, ProvenzaWarning) for w in seen)   # running unchecked is said aloud
            return out

        assert outcome("search.web") == "ran"
        assert outcome("docs.read") == "ran"
        assert outcome("docs.write") == "refused"               # the agent: fail closed
        assert outcome("search.admin") == "refused"             # closed wins over open
        assert outcome("files.delete") == "refused"
        assert outcome("files.delete", fail_open=True) == "ran"  # the tool's own setting wins
        agent.fail_open = True
        assert outcome("db.read") == "ran"
        assert outcome("search.admin") == "refused"
        assert outcome("db.read", fail_open=False) == "refused"
        with pytest.raises(ProvenzaUnavailable):
            agent.call("db.read", {}, lambda: "ran", fail_open=False)
        statuses = [e["status"] for e in agent.audit_log.entries()]
        assert statuses.count("unchecked") == 4 and statuses.count("unavailable") == 6
        assert verify(agent.audit_log.path, agent.identity.keys.public_key) == []

    def test_tool_patterns(self):
        from provenza.agent import tool_pattern
        for pattern, name, want in [("db.read", "db.read", True), ("db.read", "db.reads", False),
                                    ("db.*", "db.read", True), ("db.*", "db.", True), ("db.*", "dbx.read", False),
                                    ("*.delete", "files.delete", True), ("*.delete", "delete", False),
                                    ("*", "anything", True), ("a*b*c", "abc", True), ("a*b*c", "axbyc", True),
                                    ("a*b*c", "acb", False), ("a*a", "a", False), ("a*a", "aa", True)]:
            assert tool_pattern(pattern, name) is want, (pattern, name)

    def test_fail_mode_settings_are_checked(self, tmp_path):
        for bad in ("db.*", ["db.*", ""], [None]):
            with pytest.raises(ProvenzaConfigError):
                Agent("a", mode="standalone", identity_path=str(tmp_path / "a.json"), fail_open_tools=bad)

    def test_fail_open_runs_and_logs_locally(self, agent, server):
        agent.fail_open = True
        server.down.add("/agents/actions/check")

        @agent.tool(name="db.read")
        def read():
            return 1

        with pytest.warns(ProvenzaWarning):
            assert read() == 1
        assert list(agent.audit_log.entries())[-1]["status"] == "unchecked"

    def test_record_retries_and_a_lasting_failure_is_a_signed_gap(self, agent, server, monkeypatch):
        import provenza.agent as mod
        monkeypatch.setattr(mod, "RECORD_RETRIES", (0, 0))

        @agent.tool(name="db.read")
        def read():
            return {"ok": True}

        server.record_failures = 2
        assert read() == {"ok": True} and len(server.records) == 1    # third attempt got through
        server.record_failures = 3
        with pytest.warns(ProvenzaWarning, match="could not be recorded"):
            assert read() == {"ok": True}                             # the tool already ran: its result stands
        gap = list(agent.audit_log.entries())[-1]
        assert gap["status"] == "unrecorded" and gap["check_id"]
        assert verify(agent.audit_log.path, agent.identity.keys.public_key) == []

    def test_non_json_arguments_are_refused_before_anything_runs(self, agent, server):
        @agent.tool(name="db.read")
        def read(x):
            raise AssertionError("must not run")

        with pytest.raises(TypeError, match="JSON-serializable"):
            read(object())
        with pytest.raises(TypeError):
            read(float("nan"))
        assert server.checks == {}

    def test_chain_context(self, agent, server):
        @agent.tool(name="db.read")
        def read():
            return 1

        with agent.chain(9):
            read()
        read()
        chains = [c["chain_id"] for c in server.checks.values()]
        assert chains == [9, None]

    def test_a_check_carries_the_reason_code(self, agent, server):
        assert agent.check("db.read", {"q": 1}).reason_code == "ok"
        server.verdicts["db.drop"] = "denied"
        chk = agent.check("db.drop", {"amount": 100})
        assert not chk.allowed and chk.reason_code == "argument.max_exceeded" and chk.checked[0]["limit"] == 10

    def test_task_context(self, agent, server):
        @agent.tool(name="db.read")
        def read():
            return 1

        task = agent.current_task()
        assert task["id"] == 3 and task["task"].startswith("Reconcile")
        with agent.task(task["id"]):
            read()
            agent.check("db.read", {"q": 1})
        read()
        # the fake verified each signature over the payload naming the task
        assert [c.get("mandate_id") for c in server.checks.values()] == [3, 3, None]

    def test_the_state_a_call_depends_on_is_read_sent_and_signed(self, agent, server):
        balance = {"acct-1": 500}
        reads = []

        def state(args):
            reads.append(args)
            return {"balance": balance[args["account"]]}

        @agent.tool(name="payments.charge", state=state)
        def charge(account, amount):
            balance[account] -= amount
            return {"ok": True}

        charge("acct-1", 120)
        charge(account="acct-1", amount=5)
        # read right before each check, from the call's arguments; the fake
        # verified each signature over the payload naming the state's hash
        assert reads == [{"account": "acct-1", "amount": 120}, {"account": "acct-1", "amount": 5}]
        assert [c["state"] for c in server.checks.values()] == [{"balance": 500}, {"balance": 380}]
        # call(): a function of the arguments, or the state itself
        agent.call("payments.refund", {"account": "acct-1"}, lambda: 1, state={"balance": 375})
        agent.call("payments.refund", {"account": "acct-1"}, lambda: 1, state=lambda a: {"seen": a["account"]})
        chk = agent.check("payments.charge", {"amount": 1}, state={"balance": 375})
        assert chk.state_sha256 == content_hash({"balance": 375})
        assert [c.get("state") for c in server.checks.values()][2:] == [
            {"balance": 375}, {"seen": "acct-1"}, {"balance": 375}]
        # no state: nothing is sent - requests are as they always were
        agent.check("db.read", {"q": 1})
        assert "state" not in list(server.checks.values())[-1]

    def test_a_state_that_cannot_be_read_stops_the_call(self, agent, server):
        ran = []

        def broken(args):
            raise ConnectionError("ledger down")

        @agent.tool(name="payments.charge", state=broken)
        def charge(amount):
            ran.append(amount)

        with pytest.raises(ConnectionError):
            charge(1)
        with pytest.raises(TypeError, match="JSON object"):
            agent.call("x", {}, lambda: ran.append(2), state=lambda a: [1, 2])
        with pytest.raises(ValueError, match="bytes"):
            agent.call("x", {}, lambda: ran.append(3), state={"blob": "a" * 5000})
        with pytest.raises(TypeError, match="NaN"):
            agent.call("x", {}, lambda: ran.append(4), state={"v": float("nan")})
        assert ran == [] and server.checks == {}

    @pytest.mark.asyncio
    async def test_an_async_tool_may_read_its_state_async(self, agent, server):
        async def state(args):
            return {"version": 7}

        @agent.tool(name="docs.update", state=state)
        async def update(doc):
            return {"ok": True}

        await update("d1")
        await agent.acall("docs.update", {"doc": "d2"}, lambda: _done(), state={"version": 8})
        assert [c["state"] for c in server.checks.values()] == [{"version": 7}, {"version": 8}]
        # a sync tool cannot wait for an async state function
        with pytest.raises(TypeError, match="async"):
            agent.call("docs.update", {"doc": "d3"}, lambda: 1, state=state)

    def test_delegation_is_signed(self, agent, server):
        out = agent.delegate(7, "summarize", ["read"], tools=["db.read", "db.read"], expires_in=600)
        assert out["verified"] is True     # the fake verified the payload signature

    def test_a_new_chain_is_bound_to_its_first_hop(self, agent, server):
        out = agent.delegate(7, "summarize", ["read"])
        assert out["bound"] is True
        [st] = server.binds        # the fake verified the signature over the statement
        assert st["chain_id"] == 5 and st["chain_root"] == out["chain_root"]
        # a hop in a chain that exists binds nothing
        agent.delegate(8, "summarize", ["read"], chain_id=5)
        assert len(server.binds) == 1

    def test_a_server_naming_another_first_hop_is_refused(self, agent, server):
        server.chain_root = "ab" * 32
        with pytest.raises(ProvenzaError, match="another first hop"):
            agent.delegate(7, "summarize", ["read"])
        assert server.binds == []

    async def test_async_tools(self, agent, server):
        server.verdicts["web.fetch"] = "denied"

        @agent.tool(name="db.read")
        async def read(q: str):
            return {"q": q}

        @agent.tool(name="web.fetch")
        async def fetch(url: str):
            raise AssertionError("must not run")

        assert await read("x") == {"q": "x"}
        with pytest.raises(ProvenzaDenied):
            await fetch("https://x")
        await agent.aclose()


# ---------------------------------------------------------------------------
# standalone and the local log
# ---------------------------------------------------------------------------

class TestStandalone:
    def test_runs_without_a_server_and_signs_its_log(self, tmp_path):
        a = Agent("solo", identity_path=str(tmp_path / "solo.json"), allowed_tools=["calc.add"])
        assert a.mode == "standalone" and a.agent_id is None

        @a.tool(name="calc.add")
        def add(x, y):
            return x + y

        @a.tool(name="shell.run")
        def run(cmd):
            raise AssertionError("must not run")

        assert add(1, 2) == 3
        with pytest.raises(ProvenzaDenied):
            run("rm -rf /")
        statuses = [e["status"] for e in a.audit_log.entries()]
        assert statuses == ["recorded", "denied"]
        assert "rm -rf" not in a.audit_log.path.read_text()        # hashes, never the content
        assert verify(a.audit_log.path, a.identity.keys.public_key) == []

    def test_tampering_with_the_log_is_found(self, tmp_path):
        a = Agent("solo", identity_path=str(tmp_path / "solo.json"))

        @a.tool(name="calc.add")
        def add(x, y):
            return x + y

        for i in range(3):
            add(i, i)
        lines = a.audit_log.path.read_text().splitlines()
        edited = json.loads(lines[1])
        edited["tool"] = "calc.sub"
        (tmp_path / "solo.audit.jsonl").write_text("\n".join([lines[0], json.dumps(edited), lines[2]]) + "\n")
        problems = verify(a.audit_log.path, a.identity.keys.public_key)
        assert any("line 2" in p for p in problems)
        (tmp_path / "solo.audit.jsonl").write_text("\n".join([lines[0], lines[2]]) + "\n")   # a line removed
        assert any("chain broken" in p for p in verify(a.audit_log.path, a.identity.keys.public_key))


# ---------------------------------------------------------------------------
# record_mode="background"
# ---------------------------------------------------------------------------

class TestBackgroundRecords:
    def _agent(self, server, tmp_path):
        Agent("bg", server_url=SERVER, enrollment_token="pvz_enr_" + "x" * 20, identity_path=str(tmp_path / "bg.json"),
              transport=httpx.MockTransport(server.handle)).close()   # enroll once
        return Agent("bg", server_url=SERVER, identity_path=str(tmp_path / "bg.json"), record_mode="background",
                     transport=httpx.MockTransport(server.handle), async_transport=httpx.MockTransport(server.handle))

    def test_sync_tools_return_first_and_records_follow(self, server, tmp_path):
        agent = self._agent(server, tmp_path)

        @agent.tool(name="db.read")
        def read(i: int):
            return {"i": i}

        assert [read(i) for i in range(5)] == [{"i": i} for i in range(5)]
        assert agent.flush(timeout=10)
        assert [r["output"] for r in server.records] == [{"i": i} for i in range(5)]   # in order
        agent.close()

    def test_a_refusal_is_still_recorded_before_raising(self, server, tmp_path):
        agent = self._agent(server, tmp_path)
        server.verdicts["stripe.charge"] = "denied"

        @agent.tool(name="stripe.charge")
        def charge(amount: int):
            raise AssertionError("must not run")

        with pytest.raises(ProvenzaDenied) as exc:
            charge(1)
        assert exc.value.action_id is not None    # known at once: not deferred
        agent.close()

    def test_a_failed_background_record_is_a_gap(self, server, tmp_path, monkeypatch):
        import provenza.agent as mod
        monkeypatch.setattr(mod, "RECORD_RETRIES", (0, 0))
        agent = self._agent(server, tmp_path)
        server.record_failures = 3

        @agent.tool(name="db.read")
        def read():
            return 1

        with pytest.warns(ProvenzaWarning):
            read()
            agent.flush(timeout=10)
        assert list(agent.audit_log.entries())[-1]["status"] == "unrecorded"
        agent.close()

    async def test_async_tools(self, server, tmp_path):
        agent = self._agent(server, tmp_path)

        @agent.tool(name="db.read")
        async def read(i: int):
            return {"i": i}

        for i in range(3):
            assert await read(i) == {"i": i}
        await agent.aflush()
        assert len(server.records) == 3
        await agent.adelegate(7, "summarize", ["read"])
        await agent.aclose()


class TestApprovals:
    def test_wait_for_approval_returns_the_decision(self, agent, server):
        server.decisions[7] = ["pending_approval", "pending_approval", "approved"]
        state = agent.wait_for_approval(7, timeout=10, interval=0.01)
        assert state["decision"] == "approved" and server.decisions[7] == ["approved"]

    def test_wait_for_approval_gives_up_at_the_timeout(self, agent, server):
        state = agent.wait_for_approval(8, timeout=0, interval=0.01)
        assert state["decision"] == "pending_approval"

    async def test_async_wait(self, agent, server):
        server.decisions[9] = ["pending_approval", "denied"]
        assert (await agent.await_for_approval(9, timeout=10, interval=0.01))["decision"] == "denied"


async def _done():
    return {"ok": True}
