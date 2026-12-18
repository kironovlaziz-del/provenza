# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Agent - the SDK's entry point.

    from provenza import Agent

    agent = Agent("billing-bot")                    # PROVENZA_URL / PROVENZA_TOKEN from the environment

    @agent.tool(name="db.read")
    def read(query: str) -> dict: ...

Every call of a tool becomes a PVP action (docs/pvp/spec.md):

  connected   check on the server (rights, policies, Tool Registry,
              behaviour, breaker) -> the tool runs only if allowed -> the
              result is recorded, signed with the agent's key under the
              single-use check_id. Denied and pending calls raise and are
              recorded too. The server unreachable: the call does NOT run
              (fail-closed, written to the local audit log as
              "unavailable") unless the tool may run unchecked - fail_open
              on the tool or the call, fail_closed_tools / fail_open_tools
              on the agent (* in a name matches anything), then the
              agent's fail_open; closed wins over open.
  standalone  no server: the call runs (within allowed_tools if given) and
              is written to the local signed audit log.

What this is, said plainly: the SDK runs inside the agent's process, so it
is the agent's honest record and cooperative enforcement - code in that
process could call a tool around it. Enforcement that does not depend on the
agent is Provenza's gateways (LLM, MCP, A2A) and, next, the egress proxy.
"""

import asyncio
import contextlib
import contextvars
import functools
import hashlib
import inspect
import json
import os
import secrets
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, TypeVar

from provenza import egress_check
from provenza import identity as ids
from provenza import proxy as egress_proxy
from provenza.client import Client
from provenza.crypto import Keys, canonical, content_hash
from provenza.permit import HEADER as PERMIT_HEADER
from provenza.errors import (ProvenzaApprovalRequired, ProvenzaConfigError, ProvenzaDenied, ProvenzaError,
                             ProvenzaRequestError, ProvenzaUnavailable)

F = TypeVar("F", bound=Callable[..., Any])
_chain: contextvars.ContextVar = contextvars.ContextVar("provenza_chain_id", default=None)
# the task a person gave that calls are for (docs/proof-of-authority.md)
_mandate: contextvars.ContextVar = contextvars.ContextVar("provenza_mandate_id", default=None)
RECORD_RETRIES = (0.2, 1.0)   # seconds before the 2nd and 3rd attempt; the check lives 5 minutes


class ProvenzaWarning(UserWarning):
    """Something went wrong after a tool already ran (it could not be
    recorded on the server); the gap is in the local audit log."""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    action_type: str = "tool_call"
    version: Optional[str] = None
    digest: Optional[str] = None
    # when the server is unreachable: True runs the tool unchecked, False
    # refuses it, None leaves it to the agent (fail_open, fail_*_tools)
    fail_open: Optional[bool] = None
    # the state the call depends on: a function of the call's arguments that
    # reads it right before the check (a balance, a record's version) - or a
    # dict. An approval is given for the call in exactly this state.
    state: Optional[Any] = field(default=None, compare=False)


# the most state a call may carry (canonical JSON, bytes) - a person reads it
MAX_STATE_BYTES = 4096


def state_value(value: Any) -> Dict[str, Any]:
    """The state as it is sent and hashed: a JSON object (no NaN / Infinity)
    of at most MAX_STATE_BYTES canonical bytes."""
    value = _json_value(value, "state")
    if not isinstance(value, dict):
        raise TypeError(f"state must be a JSON object, not {type(value).__name__}")
    if len(canonical(value)) > MAX_STATE_BYTES:
        raise ValueError(f"state is more than {MAX_STATE_BYTES} bytes as canonical JSON")
    return value


def tool_pattern(pattern: str, name: str) -> bool:
    """A tool name pattern: exact, or with * standing for any run of
    characters ("search.*", "*.read"). The same in the JS and Go SDKs."""
    parts = pattern.split("*")
    if len(parts) == 1:
        return pattern == name
    if not name.startswith(parts[0]) or not name.endswith(parts[-1]):
        return False
    pos, end = len(parts[0]), len(name) - len(parts[-1])
    for part in parts[1:-1]:
        i = name.find(part, pos, end)
        if i < 0:
            return False
        pos = i + len(part)
    return pos <= end


@dataclass(frozen=True)
class Check:
    """The server's verdict for one proposed call, bound to it."""
    check_id: str
    decision: str            # allowed | denied | pending_approval
    reason: str
    tool: str
    action_type: str
    input: Dict[str, Any] = field(repr=False)
    chain_id: Optional[int] = None
    incident_type: Optional[str] = None
    policy_id: Optional[int] = None
    # the server's stable code for the verdict (docs/pvp/reason-codes.md) and the
    # argument rules it checked, with the values sent; None from a server before 0.6.0
    reason_code: Optional[str] = None
    checked: Optional[List[Dict[str, Any]]] = field(default=None, repr=False)
    # allowed: the signed permit the tool verifies (provenza.permit)
    permit: Optional[str] = field(default=None, repr=False)
    # the agent's signed action.request behind this check, with its public
    # key(s): an egress proxy that enforces the signed policy verifies it itself
    request: Optional[Dict[str, Any]] = field(default=None, repr=False)
    # the state the call was checked in (None: it came without one)
    state: Optional[Dict[str, Any]] = field(default=None, repr=False)

    @property
    def state_sha256(self) -> Optional[str]:
        return None if self.state is None else content_hash(self.state)

    @property
    def allowed(self) -> bool:
        return self.decision == "allowed"

    @property
    def permit_headers(self) -> Dict[str, str]:
        """For a tool behind provenza.permit: the header it verifies. Send the
        checked input as the request's JSON body."""
        return {PERMIT_HEADER: self.permit} if self.permit else {}

    @property
    def proxy_headers(self) -> Dict[str, str]:
        """For a proxy check: the check id the egress proxy redeems, and the
        agent's signed request, which a proxy enforcing the signed policy
        verifies with the key the signed manifest names."""
        headers = {egress_proxy.HEADER: self.check_id}
        if self.request is not None:
            headers[egress_proxy.REQUEST_HEADER] = egress_proxy.request_header(self.request)
        return headers


def _patterns(value: Iterable[str], what: str) -> List[str]:
    if isinstance(value, str):
        raise ProvenzaConfigError(f"{what} must be a list of tool names, not one string")
    out = []
    for p in value:
        if not isinstance(p, str) or not p:
            raise ProvenzaConfigError(f"{what}: every entry must be a non-empty tool name or pattern")
        out.append(p)
    return out


def _json_value(value: Any, what: str) -> Any:
    """Normalized to plain JSON (tuples become lists); refuses what has no
    JSON form, and NaN / Infinity, before anything is sent or run."""
    try:
        return json.loads(canonical(value))
    except (TypeError, ValueError) as exc:
        raise TypeError(f"{what} must be JSON-serializable (no NaN / Infinity): {exc}") from exc


def _arguments(fn: Callable, args: tuple, kwargs: dict) -> Dict[str, Any]:
    params = list(inspect.signature(fn).parameters)
    bound = inspect.signature(fn).bind(*args, **kwargs)
    bound.apply_defaults()
    data = {k: v for k, v in bound.arguments.items() if not (params and k == params[0] and k in ("self", "cls"))}
    return _json_value(data, "tool arguments")


def _output(result: Any) -> Optional[Dict[str, Any]]:
    if result is None:
        return None
    try:
        value = json.loads(canonical(result))
    except (TypeError, ValueError):
        return {"repr": repr(result)[:2000]}   # what is recorded (hashed) for a non-JSON result
    return value if isinstance(value, dict) else {"result": value}


class _Recorder:
    """record_mode="background" for sync tools: one daemon thread sends the
    records in order. A failure becomes a gap in the local audit log, as in
    sync mode. Drained by close() and at interpreter exit; a process that is
    killed loses what is still queued - the price of not waiting."""

    def __init__(self, send: Callable[..., Any]):
        import atexit
        import queue
        import threading

        self._send, self._queue = send, queue.Queue()
        self._thread = threading.Thread(target=self._work, name="provenza-recorder", daemon=True)
        self._thread.start()
        atexit.register(self.drain)

    def _work(self) -> None:
        while True:
            job = self._queue.get()
            try:
                if job is not None:
                    self._send(*job)
            finally:
                self._queue.task_done()

    def put(self, *job: Any) -> None:
        self._queue.put(job)

    def drain(self, timeout: float = 30.0) -> bool:
        """Wait until everything queued was sent (or became a gap)."""
        import threading

        done = threading.Event()
        threading.Thread(target=lambda: (self._queue.join(), done.set()), daemon=True).start()
        return done.wait(timeout)


class Agent:
    def __init__(self, name: Optional[str] = None, *, server_url: Optional[str] = None,
                 enrollment_token: Optional[str] = None, identity_path: Optional[str] = None,
                 key_store: str = "file", mode: Optional[str] = None, hybrid: bool = False,
                 allowed_tools: Optional[Iterable[str]] = None, audit_log: Optional[str] = None,
                 fail_open: bool = False, fail_open_tools: Iterable[str] = (), fail_closed_tools: Iterable[str] = (),
                 record_mode: str = "sync", timeout: float = 10.0, transport=None,
                 async_transport=None, egress_proxy: Optional[str] = None):
        self.name = name or os.environ.get("PROVENZA_AGENT_NAME") or "agent"
        server_url = server_url or os.environ.get("PROVENZA_URL")
        token = enrollment_token or os.environ.get("PROVENZA_TOKEN")
        self.mode = mode or os.environ.get("PROVENZA_MODE") or ("connected" if server_url else "standalone")
        if self.mode not in ("connected", "standalone"):
            raise ProvenzaConfigError("mode must be 'connected' or 'standalone'")
        self.identity_path = Path(identity_path or os.environ.get("PROVENZA_IDENTITY") or ids.default_path(self.name))
        self.fail_open = fail_open
        self.fail_open_tools = tuple(_patterns(fail_open_tools, "fail_open_tools"))
        self.fail_closed_tools = tuple(_patterns(fail_closed_tools, "fail_closed_tools"))
        if record_mode not in ("sync", "background"):
            raise ProvenzaConfigError("record_mode must be 'sync' or 'background'")
        self.record_mode = record_mode
        self._recorder: Optional[_Recorder] = None
        self._pending: set = set()   # background record tasks of async tools
        self.allowed_tools = frozenset(allowed_tools) if allowed_tools is not None else None
        self._client: Optional[Client] = None
        self.identity = self._load_identity(server_url, token, key_store, hybrid, timeout, transport, async_transport)
        # HTTP tools whose credential is sealed to the egress proxies are called through one (/_tools/call)
        proxy_url = egress_proxy or os.environ.get("PROVENZA_EGRESS_PROXY")
        self._tools_client: Optional[Client] = None
        if proxy_url and self._client is not None:
            self._tools_client = Client(proxy_url, self.identity.api_key, timeout=max(timeout, 60.0),
                                        transport=transport, async_transport=async_transport, api="")
        # here, not at the top: `python -m provenza.audit_log` warns if `import provenza` already imported it
        from provenza.audit_log import AuditLog

        self.audit_log = AuditLog(Path(audit_log) if audit_log else self.identity_path.with_suffix(".audit.jsonl"),
                                  self.identity.keys, self.name)

    # ------------------------------------------------------------------ setup

    def _load_identity(self, server_url, token, key_store, hybrid, timeout, transport, async_transport):
        try:
            identity = ids.load(self.identity_path)
        except FileNotFoundError:
            identity = None
        if self.mode == "standalone":
            if identity is None:
                identity = ids.Identity(keys=Keys.generate(hybrid), name=self.name)
                ids.save(identity, self.identity_path, key_store)
            return identity

        server = (server_url or (identity.server if identity else None) or "").rstrip("/")
        if not server:
            raise ProvenzaConfigError("connected mode needs server_url (or PROVENZA_URL)")
        if identity is not None and identity.server and identity.server.rstrip("/") != server:
            # never present this agent's key to a server it was not enrolled with
            raise ProvenzaConfigError(f"{self.identity_path} belongs to {identity.server}, not {server}")
        if identity is None or identity.agent_id is None:
            if not token:
                raise ProvenzaConfigError("this agent is not enrolled: pass enrollment_token (or PROVENZA_TOKEN), "
                                          "issued in Provenza under Agents -> New agent")
            client = Client(server, timeout=timeout, transport=transport, async_transport=async_transport)
            identity = ids.enroll(client, token, name=self.name, hybrid=hybrid)
            ids.save(identity, self.identity_path, key_store)
        self._client = Client(server, identity.api_key, timeout=timeout, transport=transport,
                              async_transport=async_transport)
        return identity

    @property
    def agent_id(self) -> Optional[int]:
        return self.identity.agent_id

    @property
    def server_url(self) -> Optional[str]:
        return self._client.server_url if self._client is not None else None

    def credentials(self) -> Dict[str, str]:
        """(base server URL, agent key) for clients that talk to Provenza's
        gateways themselves (integrations.openai / integrations.mcp)."""
        client = self._connected()
        if not client.api_key:
            raise ProvenzaConfigError("this agent has no API key")
        return {"server_url": client.server_url, "api_key": client.api_key}

    @property
    def fingerprint(self) -> str:
        """Give this to whoever verifies the agent's signatures."""
        return self.identity.fingerprint

    @contextlib.contextmanager
    def chain(self, chain_id: Optional[int]):
        """Tool calls inside act within this delegation chain."""
        token = _chain.set(chain_id)
        try:
            yield
        finally:
            _chain.reset(token)

    @contextlib.contextmanager
    def task(self, mandate_id: Optional[int]):
        """Calls inside act for this task a person gave (the id from
        current_task()): each signed request names it, Provenza refuses a call
        outside it, and the action's Proof of Authority starts with the person
        who gave it."""
        token = _mandate.set(None if mandate_id is None else int(mandate_id))
        try:
            yield
        finally:
            _mandate.reset(token)

    def current_task(self) -> Optional[Dict[str, Any]]:
        """The task a person gave this agent, in force: {"id", "task", "tools",
        "expires_at", ...}, or None."""
        return self._connected().get(f"/agents/{self.agent_id}/mandates/current").get("mandate")

    async def acurrent_task(self) -> Optional[Dict[str, Any]]:
        return (await self._connected().aget(f"/agents/{self.agent_id}/mandates/current")).get("mandate")

    # ------------------------------------------------------------------ protocol

    def _check_body(self, tool: ToolSpec, input: Dict[str, Any], chain_id: Optional[int],
                    state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return self._signed_check(tool, input, chain_id, state)[0]

    def _signed_check(self, tool: ToolSpec, input: Dict[str, Any], chain_id: Optional[int],
                      state: Optional[Dict[str, Any]] = None):
        """(the check body, the signed request as an egress proxy verifies it).
        `state`: the state the call depends on - sent, and its hash signed."""
        body = {"agent_id": self.agent_id, "chain_id": chain_id, "action_type": tool.action_type,
                "tool_name": tool.name, "input": input}
        if tool.version:
            body["tool_version"] = tool.version
        if tool.digest:
            body["tool_digest"] = tool.digest
        # signed, with a single-use nonce and the time: the server refuses a
        # check the agent did not sign, so a stolen API key alone gets nothing
        nonce, issued_at = secrets.token_hex(16), int(time.time())
        payload = {"type": "action.request", "agent_id": self.agent_id, "chain_id": chain_id,
                   "action_type": tool.action_type, "tool_name": tool.name, "input_sha256": content_hash(input),
                   "tool_version": tool.version, "tool_digest": tool.digest, "nonce": nonce, "issued_at": issued_at}
        mandate_id = _mandate.get()
        if mandate_id is not None:
            # signed only when named, as the server builds it
            payload["mandate_id"] = body["mandate_id"] = mandate_id
        if state is not None:
            body["state"], payload["state_sha256"] = state, content_hash(state)
        keys = self.identity.keys
        sig, pq = keys.sign(payload)
        body.update({"nonce": nonce, "issued_at": issued_at, "signature": sig})
        request = {"payload": payload, "signature": sig, "public_key": keys.public_key}
        if pq:
            body["pq_signature"] = pq
            request.update(pq_signature=pq, pq_public_key=keys.pq_public_key)
        return body, request

    @staticmethod
    def _check_of(res: Dict[str, Any], tool: ToolSpec, input: Dict[str, Any], chain_id: Optional[int],
                  request: Optional[Dict[str, Any]] = None, state: Optional[Dict[str, Any]] = None) -> Check:
        return Check(check_id=res["check_id"], decision=res["decision"], reason=res.get("reason") or "",
                     tool=tool.name, action_type=tool.action_type, input=input, chain_id=chain_id,
                     incident_type=res.get("incident_type"), policy_id=res.get("policy_id"),
                     reason_code=res.get("reason_code"), checked=res.get("checked"),
                     permit=res.get("permit"), request=request, state=state)

    @staticmethod
    def _state_of(spec: ToolSpec, inp: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The state the call depends on, read now (spec.state). An error
        reading it is raised: the call is not checked, and does not run."""
        if spec.state is None:
            return None
        value = spec.state(inp) if callable(spec.state) else spec.state
        if inspect.isawaitable(value):
            if inspect.iscoroutine(value):
                value.close()
            raise TypeError(f"{spec.name}: the state function is async; use the async API (acall, an async tool)")
        return state_value(value)

    @staticmethod
    async def _astate_of(spec: ToolSpec, inp: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if spec.state is None:
            return None
        value = spec.state(inp) if callable(spec.state) else spec.state
        if inspect.isawaitable(value):
            value = await value
        return state_value(value)

    def _record_body(self, chk: Check, output: Optional[Dict[str, Any]], duration_ms: Optional[int]) -> Dict[str, Any]:
        payload = {"check_id": chk.check_id, "agent_id": self.agent_id, "chain_id": chk.chain_id,
                   "action_type": chk.action_type, "tool_name": chk.tool,
                   "input_sha256": content_hash(chk.input), "output_sha256": content_hash(output)}
        sig, pq = self.identity.keys.sign(payload)
        return {"agent_id": self.agent_id, "chain_id": chk.chain_id, "action_type": chk.action_type,
                "tool_name": chk.tool, "input": chk.input, "output": output, "duration_ms": duration_ms,
                "check_id": chk.check_id, "signature": sig, "pq_signature": pq}

    def _connected(self) -> Client:
        if self._client is None:
            raise ProvenzaConfigError("this needs connected mode")
        return self._client

    def check(self, tool: str, input: Dict[str, Any], *, action_type: str = "tool_call",
              chain_id: Optional[int] = None, state: Optional[Dict[str, Any]] = None) -> Check:
        """Ask before doing something that is not a decorated tool. `state`:
        what the call depends on, read right before (a balance, a record's
        version) - a person approves the call in exactly this state."""
        spec, inp = ToolSpec(tool, action_type), _json_value(input, "input")
        st = None if state is None else state_value(state)
        cid = chain_id if chain_id is not None else _chain.get()
        body, request = self._signed_check(spec, inp, cid, st)
        res = self._connected().post("/agents/actions/check", body)
        return self._check_of(res, spec, inp, cid, request, st)

    async def acheck(self, tool: str, input: Dict[str, Any], *, action_type: str = "tool_call",
                     chain_id: Optional[int] = None, state: Optional[Dict[str, Any]] = None) -> Check:
        spec, inp = ToolSpec(tool, action_type), _json_value(input, "input")
        st = None if state is None else state_value(state)
        cid = chain_id if chain_id is not None else _chain.get()
        body, request = self._signed_check(spec, inp, cid, st)
        res = await self._connected().apost("/agents/actions/check", body)
        return self._check_of(res, spec, inp, cid, request, st)

    def _tools(self):
        """Where HTTP tools are called: the egress proxy when one is set
        (egress_proxy / PROVENZA_EGRESS_PROXY - it holds the tools'
        credentials), else Provenza's own HTTP tool gateway."""
        if self._tools_client is not None:
            return self._tools_client, "/_tools/call"
        return self._connected(), "/http-tools/call"

    def invoke(self, tool: str, arguments: Dict[str, Any], *, chain_id: Optional[int] = None) -> Dict[str, Any]:
        """Call an HTTP tool registered in Provenza: checked, called and
        recorded in one operation - by the egress proxy, which holds the tool's
        credential (egress_proxy), or by Provenza's gateway for a tool that
        takes none. The result is {"decision", "reason", "action_id", "status",
        "body"} for an allowed call ("error" / "withheld" instead of "body" when
        the API failed or the answer was refused). A refusal raises ProvenzaDenied."""
        spec, inp = ToolSpec(tool), _json_value(arguments, "arguments")
        cid = chain_id if chain_id is not None else _chain.get()
        client, path = self._tools()
        return self._invoked(tool, client.post(path, self._check_body(spec, inp, cid), sign=self._proxy_signer(cid)))

    async def ainvoke(self, tool: str, arguments: Dict[str, Any], *,
                      chain_id: Optional[int] = None) -> Dict[str, Any]:
        spec, inp = ToolSpec(tool), _json_value(arguments, "arguments")
        cid = chain_id if chain_id is not None else _chain.get()
        client, path = self._tools()
        return self._invoked(tool, await client.apost(path, self._check_body(spec, inp, cid),
                                                      sign=self._proxy_signer(cid)))

    def _proxy_signer(self, chain_id: Optional[int]):
        """Through an egress proxy: the agent's signed request over the HTTP
        request itself (route "_tools"), which a proxy in enforce mode requires
        on every path (docs/pvp/edge.md, section 4)."""
        if self._tools_client is None:
            return None

        def sign(raw: bytes) -> Dict[str, str]:
            spec = ToolSpec(egress_proxy.tool_name("_tools"), egress_proxy.ACTION_TYPE)
            _, request = self._signed_check(spec, egress_proxy.descriptor("_tools", "POST", "/call", body=raw),
                                            chain_id)
            return {egress_proxy.REQUEST_HEADER: egress_proxy.request_header(request)}
        return sign

    # ------------------------------------------------------------ approvals

    def approval(self, action_id: int) -> Dict[str, Any]:
        """Where a held call stands: {"action_id", "decision" (pending_approval,
        approved, denied, expired), "decided_at", "used", "redeemable_until"}."""
        return self._connected().get(f"/agents/actions/{int(action_id)}/decision")

    async def aapproval(self, action_id: int) -> Dict[str, Any]:
        return await self._connected().aget(f"/agents/actions/{int(action_id)}/decision")

    def wait_for_approval(self, action_id: int, *, timeout: float = 600.0, interval: float = 5.0) -> Dict[str, Any]:
        """Wait until a person decides on a held call (ProvenzaApprovalRequired.action_id)
        or the timeout passes, and return the last state. When it is "approved",
        make exactly the same call again - with the same arguments, in the same
        chain - before redeemable_until: it runs once. Nothing is replayed for you."""
        deadline = time.monotonic() + timeout
        while True:
            state = self.approval(action_id)
            if state.get("decision") != "pending_approval" or time.monotonic() >= deadline:
                return state
            time.sleep(max(0.5, min(interval, deadline - time.monotonic())))

    async def await_for_approval(self, action_id: int, *, timeout: float = 600.0,
                                 interval: float = 5.0) -> Dict[str, Any]:
        deadline = time.monotonic() + timeout
        while True:
            state = await self.aapproval(action_id)
            if state.get("decision") != "pending_approval" or time.monotonic() >= deadline:
                return state
            await asyncio.sleep(max(0.5, min(interval, deadline - time.monotonic())))

    def attest(self, evidence: str) -> Dict[str, Any]:
        """Prove where this agent runs (provenza.attest has the token sources).
        Returns the server's record: {"ok", "reason", "identity", "valid_until", ...}."""
        c = self._connected()
        ch = c.post(f"/agents/{self.agent_id}/attestation/challenge", {})
        return c.post(f"/agents/{self.agent_id}/attestation", self._attestation(ch, evidence))

    async def aattest(self, evidence: str) -> Dict[str, Any]:
        c = self._connected()
        ch = await c.apost(f"/agents/{self.agent_id}/attestation/challenge", {})
        return await c.apost(f"/agents/{self.agent_id}/attestation", self._attestation(ch, evidence))

    def _attestation(self, ch: Dict[str, Any], evidence: str) -> Dict[str, Any]:
        evidence = evidence.strip()
        sig, pq = self.identity.keys.sign({
            "type": "provenza.agent.attestation", "v": 1, "challenge": ch["challenge"], "agent_id": self.agent_id,
            "kind": ch["kind"], "evidence_sha256": hashlib.sha256(evidence.encode()).hexdigest()})
        body = {"challenge": ch["challenge"], "kind": ch["kind"], "evidence": evidence, "signature": sig}
        if pq:
            body["pq_signature"] = pq
        return body

    def egress_selfcheck(self, timeout: float = 3.0) -> Dict[str, Any]:
        """Is this host confined to the egress proxy? Tries the server's targets
        and beacon directly and reports, signed (provenza.egress_check). Returns
        the server's verdict: {"verdict": "confined" | "open", ...}."""
        c = self._connected()
        started = c.post("/agents/egress-check", {})
        results = [{"target": t, "reachable": egress_check.connect(t, timeout)} for t in started["targets"]]
        return c.post(f"/agents/egress-check/{started['check_id']}/report",
                      self._egress_report(started, results, egress_check.beacon(started["beacon_url"], timeout)))

    async def aegress_selfcheck(self, timeout: float = 3.0) -> Dict[str, Any]:
        c = self._connected()
        started = await c.apost("/agents/egress-check", {})
        reached = await asyncio.gather(*(egress_check.aconnect(t, timeout) for t in started["targets"]))
        results = [{"target": t, "reachable": r} for t, r in zip(started["targets"], reached)]
        return await c.apost(f"/agents/egress-check/{started['check_id']}/report",
                             self._egress_report(started, results,
                                                 await egress_check.abeacon(started["beacon_url"], timeout)))

    def _egress_report(self, started: Dict[str, Any], results: list, beacon_reached: bool) -> Dict[str, Any]:
        sig, pq = self.identity.keys.sign(egress_check.payload(self.agent_id, started["check_id"], results,
                                                               beacon_reached))
        body = {"results": results, "beacon_reached": beacon_reached, "signature": sig}
        if pq:
            body["pq_signature"] = pq
        return body

    def http_tools(self) -> list:
        """The HTTP tools this agent may invoke: name, description, method, input_schema."""
        return self._connected().get("/http-tools/available")["tools"]

    @staticmethod
    def _invoked(tool: str, res: Dict[str, Any]) -> Dict[str, Any]:
        if res.get("decision") != "allowed":
            cls = ProvenzaApprovalRequired if res.get("decision") == "pending_approval" else ProvenzaDenied
            raise cls(tool, res.get("reason") or "", res.get("decision") or "denied", res.get("incident_type"),
                      None, res.get("action_id"), reason_code=res.get("reason_code"))
        return res

    def proxy_check(self, route: str, method: str, path: str, *, query=None, body=None,
                    chain_id: Optional[int] = None) -> Check:
        """Check a request to send through the egress proxy (SDK mode). Send it
        with check.proxy_headers; the proxy records it - do not record() it."""
        return self.check(egress_proxy.tool_name(route), egress_proxy.descriptor(
            route, method, path, query=query, body=body), action_type=egress_proxy.ACTION_TYPE, chain_id=chain_id)

    async def aproxy_check(self, route: str, method: str, path: str, *, query=None, body=None,
                           chain_id: Optional[int] = None) -> Check:
        return await self.acheck(egress_proxy.tool_name(route), egress_proxy.descriptor(
            route, method, path, query=query, body=body), action_type=egress_proxy.ACTION_TYPE, chain_id=chain_id)

    def proxy_request_headers(self, route: str, method: str, path: str, *, query=None, body=None,
                              chain_id: Optional[int] = None) -> Dict[str, str]:
        """The headers for a request through the egress proxy: a check when
        Provenza answers (proxy_check); while it is unreachable, only the
        agent's signed request - a proxy that enforces the signed policy then
        judges it by the signed release alone, for at most the release's
        offline time, and Provenza records it when it is back
        (docs/pvp/edge.md, section 6)."""
        try:
            return self.proxy_check(route, method, path, query=query, body=body, chain_id=chain_id).proxy_headers
        except ProvenzaUnavailable:
            return self._offline_headers(route, method, path, query, body, chain_id)

    async def aproxy_request_headers(self, route: str, method: str, path: str, *, query=None, body=None,
                                     chain_id: Optional[int] = None) -> Dict[str, str]:
        try:
            return (await self.aproxy_check(route, method, path, query=query, body=body,
                                            chain_id=chain_id)).proxy_headers
        except ProvenzaUnavailable:
            return self._offline_headers(route, method, path, query, body, chain_id)

    def _offline_headers(self, route, method, path, query, body, chain_id) -> Dict[str, str]:
        spec = ToolSpec(egress_proxy.tool_name(route), egress_proxy.ACTION_TYPE)
        inp = egress_proxy.descriptor(route, method, path, query=query, body=body)
        cid = chain_id if chain_id is not None else _chain.get()
        _, request = self._signed_check(spec, inp, cid)
        return {egress_proxy.REQUEST_HEADER: egress_proxy.request_header(request)}

    def record(self, check: Check, output: Any = None, duration_ms: Optional[int] = None) -> Dict[str, Any]:
        """Record what was done under a check (once). Retries a server that
        is down; a 409 on a retry means an earlier attempt got through."""
        body = self._record_body(check, _output(output) if not isinstance(output, dict) else
                                 _json_value(output, "output"), duration_ms)
        for attempt, pause in enumerate((0.0, *RECORD_RETRIES)):
            if pause:
                time.sleep(pause)
            try:
                return self._connected().post("/agents/actions/record", body)
            except ProvenzaUnavailable:
                if attempt == len(RECORD_RETRIES):
                    raise
            except ProvenzaRequestError as exc:
                if exc.status == 409 and attempt > 0:
                    return {"id": None, "check_id": check.check_id, "note": "recorded by an earlier attempt"}
                raise
        raise AssertionError("unreachable")  # pragma: no cover

    async def arecord(self, check: Check, output: Any = None, duration_ms: Optional[int] = None) -> Dict[str, Any]:
        body = self._record_body(check, _output(output) if not isinstance(output, dict) else
                                 _json_value(output, "output"), duration_ms)
        for attempt, pause in enumerate((0.0, *RECORD_RETRIES)):
            if pause:
                await asyncio.sleep(pause)
            try:
                return await self._connected().apost("/agents/actions/record", body)
            except ProvenzaUnavailable:
                if attempt == len(RECORD_RETRIES):
                    raise
            except ProvenzaRequestError as exc:
                if exc.status == 409 and attempt > 0:
                    return {"id": None, "check_id": check.check_id, "note": "recorded by an earlier attempt"}
                raise
        raise AssertionError("unreachable")  # pragma: no cover

    def delegate(self, to_agent_id: int, task: str, capabilities: Iterable[str] = (), *,
                 tools: Optional[Iterable[str]] = None, expires_in: Optional[int] = None,
                 chain_id: Optional[int] = None) -> Dict[str, Any]:
        """Hand a task and a subset of this agent's rights to another agent
        (signed, single-use nonce). Returns the server's answer with chain_id.
        A delegation that starts a chain is then bound to it: this agent signs
        which chain its first hop started (chain.bind) - "bound" in the answer."""
        client = self._connected()
        body, payload = self._delegation(to_agent_id, task, capabilities, tools, expires_in, chain_id)
        res = client.post(f"/agents/{self.agent_id}/delegate", body)
        bind = self._chain_bind(res, payload)
        if bind is not None:
            try:
                client.post(f"/agents/{self.agent_id}/delegation-chains/{res['chain_id']}/bind", bind)
                res["bound"] = True
            except ProvenzaError as exc:
                res["bound"] = False
                warnings.warn(f"chain {res['chain_id']} was not bound to its first hop: {exc}", stacklevel=2)
        return res

    async def adelegate(self, to_agent_id: int, task: str, capabilities: Iterable[str] = (), *,
                        tools: Optional[Iterable[str]] = None, expires_in: Optional[int] = None,
                        chain_id: Optional[int] = None) -> Dict[str, Any]:
        client = self._connected()
        body, payload = self._delegation(to_agent_id, task, capabilities, tools, expires_in, chain_id)
        res = await client.apost(f"/agents/{self.agent_id}/delegate", body)
        bind = self._chain_bind(res, payload)
        if bind is not None:
            try:
                await client.apost(f"/agents/{self.agent_id}/delegation-chains/{res['chain_id']}/bind", bind)
                res["bound"] = True
            except ProvenzaError as exc:
                res["bound"] = False
                warnings.warn(f"chain {res['chain_id']} was not bound to its first hop: {exc}", stacklevel=2)
        return res

    def _delegation(self, to_agent_id, task, capabilities, tools, expires_in, chain_id):
        """(the request body, the payload it signs)."""
        caps = list(capabilities)
        tools = list(tools) if tools is not None else None
        cid = chain_id if chain_id is not None else _chain.get()
        payload = {"from_agent_id": self.agent_id, "to_agent_id": to_agent_id, "task": task,
                   "delegated_capabilities": sorted(caps), "chain_id": cid, "nonce": secrets.token_hex(16),
                   "issued_at": int(time.time()), "expires_in": expires_in}
        if tools is not None:
            payload["delegated_tools"] = sorted(set(tools))
        sig, pq = self.identity.keys.sign(payload)
        body = {k: payload[k] for k in ("to_agent_id", "task", "chain_id", "nonce", "issued_at", "expires_in")}
        body.update(delegated_capabilities=caps, delegated_tools=tools, signature=sig, pq_signature=pq)
        return body, payload

    def _chain_bind(self, res: Dict[str, Any], payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """The chain.bind statement for a delegation that started a chain - or
        None (a hop in a chain that exists, or a server that names no chain
        root). The first hop is signed before the chain has an id; this binds
        the two (docs/agent-signing.md). Its SHA-256 is computed here: a server
        that names another one is refused."""
        if payload["chain_id"] is not None or not res.get("chain_root"):
            return None
        root = hashlib.sha256(canonical(payload)).hexdigest()
        if res["chain_root"] != root:
            raise ProvenzaError(f"the server names another first hop for chain {res.get('chain_id')} "
                                f"({res['chain_root'][:16]}, not {root[:16]})")
        statement = {"type": "chain.bind", "agent_id": self.agent_id, "chain_id": res["chain_id"],
                     "chain_root": root, "nonce": secrets.token_hex(16), "issued_at": int(time.time())}
        sig, pq = self.identity.keys.sign(statement)
        return {"chain_root": root, "nonce": statement["nonce"], "issued_at": statement["issued_at"],
                "signature": sig, "pq_signature": pq}

    # ------------------------------------------------------------------ tools

    def tool(self, fn: Optional[F] = None, *, name: Optional[str] = None, action_type: str = "tool_call",
             version: Optional[str] = None, digest: Optional[str] = None, fail_open: Optional[bool] = None,
             state: Optional[Callable[[Dict[str, Any]], Any]] = None):
        """Decorate a function (sync or async) so every call is governed.
        fail_open=True/False sets what this tool does when the server is
        unreachable, whatever the agent's own setting. state(arguments)
        reads what the call depends on right before each check (async for an
        async tool allowed): a person approves the call in exactly that state,
        and the approved call runs only if it is still the same."""
        def decorate(f: F) -> F:
            spec = ToolSpec(name or f.__name__, action_type, version, digest, fail_open, state)
            if inspect.iscoroutinefunction(f):
                @functools.wraps(f)
                async def async_wrapper(*args, **kwargs):
                    return await self._arun(spec, f, args, kwargs)
                async_wrapper.provenza_tool = spec
                return async_wrapper  # type: ignore[return-value]

            @functools.wraps(f)
            def wrapper(*args, **kwargs):
                return self._run(spec, f, args, kwargs)
            wrapper.provenza_tool = spec
            return wrapper  # type: ignore[return-value]

        return decorate(fn) if fn is not None else decorate

    def runs_unchecked(self, spec: ToolSpec) -> bool:
        """When the server can't be reached, does this tool run without its
        check? The tool's own fail_open first, then fail_closed_tools (a
        match always refuses), then fail_open_tools, then the agent's fail_open."""
        if spec.fail_open is not None:
            return spec.fail_open
        if any(tool_pattern(p, spec.name) for p in self.fail_closed_tools):
            return False
        if any(tool_pattern(p, spec.name) for p in self.fail_open_tools):
            return True
        return self.fail_open

    def _unavailable(self, spec: ToolSpec, inp: Dict[str, Any], exc: ProvenzaUnavailable) -> ProvenzaUnavailable:
        """Fail closed: the tool did not run. The refusal goes into the local,
        signed audit log, so the gap in the server's record is accounted for."""
        self.audit_log.append(status="unavailable", tool=spec.name, action_type=spec.action_type,
                              input_sha256=content_hash(inp), reason=f"{type(exc).__name__}: {str(exc)[:200]}")
        return exc

    def _local_refusal(self, spec: ToolSpec, inp: Dict[str, Any]) -> None:
        if self.allowed_tools is not None and spec.name not in self.allowed_tools:
            reason = "not in this agent's allowed_tools (standalone)"
            self.audit_log.append(status="denied", tool=spec.name, action_type=spec.action_type,
                                  input_sha256=content_hash(inp), reason=reason)
            raise ProvenzaDenied(spec.name, reason)

    def _local(self, spec: ToolSpec, inp, status: str, output, duration_ms: int, reason: str = "") -> None:
        self.audit_log.append(status=status, tool=spec.name, action_type=spec.action_type,
                              input_sha256=content_hash(inp), output_sha256=content_hash(output),
                              duration_ms=duration_ms, reason=reason)

    def _refused(self, spec: ToolSpec, chk: Check, action: Optional[Dict[str, Any]]) -> ProvenzaDenied:
        cls = ProvenzaApprovalRequired if chk.decision == "pending_approval" else ProvenzaDenied
        return cls(spec.name, chk.reason, chk.decision, chk.incident_type, chk.check_id,
                   (action or {}).get("id"), reason_code=chk.reason_code, checked=chk.checked)

    def _gap(self, spec: ToolSpec, chk: Check, output, duration_ms: int, exc: Exception) -> None:
        self.audit_log.append(status="unrecorded", tool=spec.name, action_type=spec.action_type,
                              check_id=chk.check_id, input_sha256=content_hash(chk.input),
                              output_sha256=content_hash(output), duration_ms=duration_ms,
                              reason=f"{type(exc).__name__}: {str(exc)[:200]}")
        warnings.warn(f"{spec.name} ran but could not be recorded on the server ({exc}); the gap is in "
                      f"{self.audit_log.path}", ProvenzaWarning, stacklevel=3)

    # the one governed path: everything above and every integration ends here

    def call(self, tool: str, arguments: Dict[str, Any], fn: Callable[[], Any], *,
             action_type: str = "tool_call", output_of: Optional[Callable[[Any], Any]] = None,
             fail_open: Optional[bool] = None, state: Any = None) -> Any:
        """Govern one call whose arguments you already have as a dict -
        check, run fn() only if allowed, record. What the integrations use.
        output_of(result) chooses what is recorded (default: the result);
        fail_open, as on tool(), overrides the agent for this call; state, as
        on tool() - a function of the arguments, or the state itself (a dict)."""
        return self._govern(ToolSpec(tool, action_type, fail_open=fail_open, state=state),
                            _json_value(arguments, "tool arguments"), fn, output_of)

    async def acall(self, tool: str, arguments: Dict[str, Any], fn: Callable[[], Any], *,
                    action_type: str = "tool_call", output_of: Optional[Callable[[Any], Any]] = None,
                    fail_open: Optional[bool] = None, state: Any = None) -> Any:
        """call() for a coroutine: fn() returns an awaitable (and state may be async)."""
        return await self._agovern(ToolSpec(tool, action_type, fail_open=fail_open, state=state),
                                   _json_value(arguments, "tool arguments"), fn, output_of)

    def _run(self, spec: ToolSpec, f: Callable, args: tuple, kwargs: dict) -> Any:
        return self._govern(spec, _arguments(f, args, kwargs), lambda: f(*args, **kwargs))

    async def _arun(self, spec: ToolSpec, f: Callable, args: tuple, kwargs: dict) -> Any:
        return await self._agovern(spec, _arguments(f, args, kwargs), lambda: f(*args, **kwargs))

    def _govern(self, spec: ToolSpec, inp: Dict[str, Any], fn: Callable[[], Any], output_of=None) -> Any:
        out = (lambda r: _output(output_of(r))) if output_of else _output
        if self.mode == "standalone":
            self._local_refusal(spec, inp)
            return self._timed_local(spec, fn, inp, "recorded", out)
        st = self._state_of(spec, inp)
        try:
            res = self._connected().post("/agents/actions/check", self._check_body(spec, inp, _chain.get(), st))
        except ProvenzaUnavailable as exc:
            if not self.runs_unchecked(spec):
                raise self._unavailable(spec, inp, exc)
            warnings.warn(f"{spec.name}: Provenza unreachable, running unchecked (fail_open)", ProvenzaWarning,
                          stacklevel=4)
            return self._timed_local(spec, fn, inp, "unchecked", out)
        chk = self._check_of(res, spec, inp, _chain.get(), state=st)
        if not chk.allowed:
            raise self._refused(spec, chk, self._try_record(spec, chk, None, None))
        started = time.monotonic()
        try:
            result = fn()
        except Exception as exc:
            self._record_after(spec, chk, {"error": type(exc).__name__}, int((time.monotonic() - started) * 1000))
            raise
        self._record_after(spec, chk, out(result), int((time.monotonic() - started) * 1000))
        return result

    def _record_after(self, spec, chk, output, duration_ms) -> None:
        if self.record_mode == "background":
            if self._recorder is None:
                self._recorder = _Recorder(self._try_record)
            self._recorder.put(spec, chk, output, duration_ms)
        else:
            self._try_record(spec, chk, output, duration_ms)

    async def _agovern(self, spec: ToolSpec, inp: Dict[str, Any], fn: Callable[[], Any], output_of=None) -> Any:
        out = (lambda r: _output(output_of(r))) if output_of else _output
        if self.mode == "standalone":
            self._local_refusal(spec, inp)
            started = time.monotonic()
            result = await fn()
            self._local(spec, inp, "recorded", out(result), int((time.monotonic() - started) * 1000))
            return result
        st = await self._astate_of(spec, inp)
        try:
            res = await self._connected().apost("/agents/actions/check",
                                                self._check_body(spec, inp, _chain.get(), st))
        except ProvenzaUnavailable as exc:
            if not self.runs_unchecked(spec):
                raise self._unavailable(spec, inp, exc)
            warnings.warn(f"{spec.name}: Provenza unreachable, running unchecked (fail_open)", ProvenzaWarning,
                          stacklevel=4)
            started = time.monotonic()
            result = await fn()
            self._local(spec, inp, "unchecked", out(result), int((time.monotonic() - started) * 1000))
            return result
        chk = self._check_of(res, spec, inp, _chain.get(), state=st)
        if not chk.allowed:
            raise self._refused(spec, chk, await self._atry_record(spec, chk, None, None))
        started = time.monotonic()
        try:
            result = await fn()
        except Exception as exc:
            await self._arecord_after(spec, chk, {"error": type(exc).__name__},
                                      int((time.monotonic() - started) * 1000))
            raise
        await self._arecord_after(spec, chk, out(result), int((time.monotonic() - started) * 1000))
        return result

    async def _arecord_after(self, spec, chk, output, duration_ms) -> None:
        if self.record_mode == "background":
            task = asyncio.get_running_loop().create_task(self._atry_record(spec, chk, output, duration_ms))
            self._pending.add(task)
            task.add_done_callback(self._pending.discard)
        else:
            await self._atry_record(spec, chk, output, duration_ms)

    def _timed_local(self, spec: ToolSpec, fn: Callable[[], Any], inp, status: str, out=_output) -> Any:
        started = time.monotonic()
        result = fn()
        self._local(spec, inp, status, out(result), int((time.monotonic() - started) * 1000))
        return result

    def _try_record(self, spec, chk, output, duration_ms) -> Optional[Dict[str, Any]]:
        try:
            return self.record(chk, output, duration_ms)
        except (ProvenzaUnavailable, ProvenzaRequestError) as exc:
            self._gap(spec, chk, output, duration_ms or 0, exc)
            return None

    async def _atry_record(self, spec, chk, output, duration_ms) -> Optional[Dict[str, Any]]:
        try:
            return await self.arecord(chk, output, duration_ms)
        except (ProvenzaUnavailable, ProvenzaRequestError) as exc:
            self._gap(spec, chk, output, duration_ms or 0, exc)
            return None

    # ------------------------------------------------------------------ lifecycle

    def flush(self, timeout: float = 30.0) -> bool:
        """Wait for background records of sync tools; True when all were sent
        (or written as gaps)."""
        return self._recorder.drain(timeout) if self._recorder is not None else True

    async def aflush(self) -> None:
        """Wait for background records of async tools."""
        if self._pending:
            await asyncio.gather(*list(self._pending), return_exceptions=True)

    def close(self) -> None:
        self.flush()
        for c in (self._client, self._tools_client):
            if c is not None:
                c.close()

    async def aclose(self) -> None:
        await self.aflush()
        for c in (self._client, self._tools_client):
            if c is not None:
                await c.aclose()

    def __enter__(self) -> "Agent":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    async def __aenter__(self) -> "Agent":
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()
        self.close()
