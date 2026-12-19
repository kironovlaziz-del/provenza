# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
HTTP tool gateway - an HTTP API as a tool the agent can only reach through
Provenza.

    agent ──signed request──► POST /http-tools/call ──► PVP check ──► the API
                                                           │      (address
                         record (executed_by="http_gateway") ◄┘     held here)

  credentials   the address is registered by an admin; the agent sends the tool
                name and arguments. This server holds no credential: a tool
                that takes one is sealed to the egress proxies
                (app/pvp/sealed.py) and refused here
  one operation check -> call -> record happen together, here: there is no
                window in which an agent holds an allowed check and decides
                not to report what it did. Denied, pending and refused calls
                are recorded too
  identity      the agent signs the request like /agents/actions/check
                (nonce, issued_at, signature): a stolen API key alone calls
                nothing
  definition    method, URL, input schema and description are pinned in the
                Tool Registry when the admin saves them; the check reports
                the digest computed here
  arguments     checked against the tool's input schema, all the way down
                (app/pvp/schema_check.py; the proxy checks the same) before
                anything is sent; path placeholders ({id}) take one
                URL-encoded segment
  the body      JSON, or form-encoded (body_encoding "form": string
                arguments only, so the API reads back exactly the arguments
                the permit is bound to)
  the call      SSRF-guarded client (core/outbound.py): no redirects, no
                private addresses unless the operator allows them; the
                response is read up to max_response_bytes
  the tool too  for body methods the signed permit of the check goes along
                (Provenza-Permit), so an API behind provenza.permit accepts
                calls made through Provenza only
  the output    recorded; oversized or malformed structures are withheld
  the state     a tool with a state_url: the state the call depends on is
                read here (or by the egress proxy that holds the
                credential) right before the check, and the call is checked
                - and any approval taken - in it (app/pvp/gateway_state.py)
"""

import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode

import httpx
from fastapi import status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.reason_codes import Refusal
from app.core.db_race import insert_or_get
from app.pvp import enforcement
from app.core.errors import api_error
from app.core.outbound import error_detail, guarded_async_client
from app.models.agent import Agent
from app.models.http_tool import HttpTool
from app.models.tool_registry import ToolRegistryEntry
from app.pvp import permits
from app.pvp.guard import structure_findings
from app.pvp.model import ALLOWED, PENDING_APPROVAL, PVPActionRequest
from app.pvp.orchestrator import PVPOrchestrator
from app.pvp.schema_check import value_depth_ok, value_problems
from app.services.supply_chain import manifest_digest

EXECUTOR = "http_gateway"
BODY_METHODS = ("POST", "PUT", "PATCH")
METHODS = ("GET", "DELETE", *BODY_METHODS)
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]{0,63})\}")


FORM = "form"
FORM_TYPE = "application/x-www-form-urlencoded"


def definition(tool: HttpTool) -> Dict[str, Any]:
    """What is pinned: everything that decides what a call does. The body's
    encoding only when it is not JSON, so tools saved before it keep their digest."""
    out = {"name": tool.name, "method": tool.method, "url": tool.url, "input_schema": tool.input_schema,
           "description": tool.description}
    if getattr(tool, "body_encoding", None) == FORM:
        out["body_encoding"] = FORM
    if getattr(tool, "state_url", None):
        # where the state is read decides what an approval is bound to: pinned with the rest
        out["state_url"] = tool.state_url
        if tool.state_pointer:
            out["state_pointer"] = tool.state_pointer
    return out


def placeholders(url: str) -> List[str]:
    return PLACEHOLDER.findall(url.split("?", 1)[0])


def argument_problems(schema: Optional[dict], arguments: Dict[str, Any], url: str,
                      body_encoding: Optional[str] = None) -> List[str]:
    """The input schema, all the way down (schema_check), the path placeholders,
    and for a form body: string arguments only."""
    problems = []
    if not value_depth_ok(arguments):
        problems.append("the arguments are nested too deeply")
    elif isinstance(schema, dict):
        problems += value_problems(schema, arguments)
    for name in placeholders(url):
        value = arguments.get(name)
        if isinstance(value, bool) or not isinstance(value, (str, int)) or str(value) in ("", ".", ".."):
            problems.append(f"path argument '{name}' must be a non-empty string or an integer")
    if body_encoding == FORM:
        problems += [f"argument '{k}' must be a string (the tool sends a form)"
                     for k in sorted(arguments) if not isinstance(arguments[k], str)]
    return problems


def build_request(tool: HttpTool, arguments: Dict[str, Any]) -> Tuple[str, Optional[Dict[str, Any]], Optional[bytes]]:
    """(url, query params, JSON body). Path placeholders take one encoded
    segment each; a body method sends all the arguments as the JSON body (the
    input the permit is bound to); GET / DELETE send the others as the query."""
    used = set(placeholders(tool.url))
    url = PLACEHOLDER.sub(lambda m: quote(str(arguments[m.group(1)]), safe="") if m.group(1) in used else m.group(0),
                          tool.url)
    if tool.method in BODY_METHODS:
        if getattr(tool, "body_encoding", None) == FORM:
            # every argument, sorted by name (as Go's url.Values.Encode): what the API parses back
            return url, None, urlencode(sorted(arguments.items())).encode("ascii")
        return url, None, json.dumps(arguments, ensure_ascii=False, allow_nan=False).encode("utf-8")
    query = {}
    for k, v in arguments.items():
        if k in used:
            continue
        if isinstance(v, bool):
            query[k] = "true" if v else "false"
        elif isinstance(v, (str, int, float)):
            query[k] = v
        elif isinstance(v, list) and all(isinstance(i, (str, int, float)) and not isinstance(i, bool) for i in v):
            query[k] = v
        else:
            raise ValueError(f"argument '{k}' cannot go in a query string")
    return url, query, None


async def _send(tool: HttpTool, url: str, query: Optional[dict], body: Optional[bytes],
                permit: Optional[str]) -> Dict[str, Any]:
    headers = {"Accept": "application/json", "User-Agent": "provenza-http-gateway/1"}
    if body is not None:
        headers["Content-Type"] = FORM_TYPE if getattr(tool, "body_encoding", None) == FORM else "application/json"
        if permit and tool.send_permit:
            headers[permits.HEADER] = permit
    limit = tool.max_response_bytes
    try:
        async with guarded_async_client(timeout=float(tool.timeout_seconds)) as client:
            async with client.stream(tool.method, url, params=query, content=body, headers=headers) as resp:
                chunks, size = [], 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > limit:
                        return {"status": resp.status_code, "withheld": ["response_too_large"]}
                    chunks.append(chunk)
                raw = b"".join(chunks)
                status_code, ctype = resp.status_code, resp.headers.get("content-type", "")
                if 300 <= status_code < 400:
                    return {"status": status_code, "upstream_error": "redirects are not followed"}
                if status_code >= 400:   # the JSON error message only, never the raw page
                    return {"status": status_code,
                            "upstream_error": error_detail(httpx.Response(status_code, content=raw))}
    except (httpx.HTTPError, httpx.InvalidURL) as exc:
        return {"upstream_error": f"{type(exc).__name__}: {str(exc)[:200]}"}
    if not raw:
        return {"status": status_code, "body": None}
    if "json" in ctype:
        try:
            return {"status": status_code, "body": json.loads(raw)}
        except ValueError:
            return {"status": status_code, "withheld": ["invalid_json"]}
    try:
        return {"status": status_code, "body": {"text": raw.decode("utf-8")}}
    except UnicodeDecodeError:
        return {"status": status_code, "withheld": ["binary_response"]}


class HttpToolGateway:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def tool(self, org_id: int, name: str) -> HttpTool:
        t = (await self.db.execute(select(HttpTool).where(HttpTool.org_id == org_id, HttpTool.name == name,
                                                          HttpTool.enabled.is_(True)))).scalar_one_or_none()
        if t is None:
            raise api_error(status.HTTP_404_NOT_FOUND, "http_tool.not_found", name=name[:100])
        return t

    async def pin(self, tool: HttpTool, user_id: int) -> None:
        """The admin's definition is the approved one: pin its digest in the
        Tool Registry (creating or re-approving the entry). The caller commits."""
        from datetime import datetime, timezone

        tool.digest = manifest_digest(definition(tool))
        now = datetime.now(timezone.utc)
        entry = (await self.db.execute(select(ToolRegistryEntry).where(
            ToolRegistryEntry.org_id == tool.org_id, ToolRegistryEntry.pattern == tool.name))).scalar_one_or_none()
        if entry is None:
            entry, _ = await insert_or_get(
                self.db, ToolRegistryEntry(org_id=tool.org_id, pattern=tool.name, kind="tool", discovered=False,
                                           seen_count=0, first_seen_at=now),
                lambda: self.db.scalar(select(ToolRegistryEntry).where(
                    ToolRegistryEntry.org_id == tool.org_id, ToolRegistryEntry.pattern == tool.name)))
        entry.display_name = tool.name
        entry.source = f"http:{tool.method} {tool.url}"[:500]
        entry.pinned_digest, entry.status = tool.digest, "approved"
        entry.approved_by, entry.approved_at, entry.drift_details = user_id, now, None
        entry.notes = "HTTP tool called through Provenza; its definition is pinned when an admin saves it"
        await self.db.flush()
        tool.registry_entry_id = entry.id

    async def available(self, agent: Agent) -> List[Dict[str, Any]]:
        """The HTTP tools this agent holds the right to, as an agent framework
        describes tools: name, description, input schema."""
        from app.services.agent_rights import own_rights

        allowed = set(own_rights(agent).tools)
        rows = (await self.db.execute(select(HttpTool).where(HttpTool.org_id == agent.org_id,
                                                             HttpTool.enabled.is_(True))
                                      .order_by(HttpTool.name))).scalars()
        from app.pvp.hidden_text import servable

        out = [{"name": t.name, "description": t.description or "", "method": t.method,
                "input_schema": t.input_schema or {"type": "object"}} for t in rows if t.name in allowed]
        return [d for d in out if servable(d)]   # saved before the hidden-text check existed

    async def _state(self, agent: Agent, tool: HttpTool, arguments: Dict[str, Any], executor: str,
                     proxy_read: Optional[Tuple[Optional[dict], Optional[str]]]):
        """(state_read for the check, why it could not be read) for a tool with a state_url."""
        from app.pvp import gateway_state
        from app.services.agent_rights import own_rights

        if not tool.state_url or tool.name not in set(own_rights(agent).tools):
            return None, None   # nothing is read for a call the agent holds no right to: it is refused
        if executor != EXECUTOR:
            state, error = gateway_state.from_proxy(*(proxy_read or (None, "state.not_read")))
            return ((state, "egress_proxy"), None) if state is not None else (None, error)
        if (tool.credential_source or "none") != "none":
            return None, None   # refused below: its credential is sealed to the egress proxies
        try:
            return (await gateway_state.read_http(tool, arguments), EXECUTOR), None
        except gateway_state.StateError as exc:
            return None, exc.code

    async def _judge(self, agent: Agent, req: PVPActionRequest, executor: str,
                     proxy_read: Optional[Tuple[Optional[dict], Optional[str]]] = None):
        """The check and everything this gateway refuses before sending. A
        refusal is recorded here and returned; otherwise (None, the context
        to send with). `executor`: this gateway, or the egress proxy that
        will send it (it holds the credential). `proxy_read`: (the state,
        or why not) the egress proxy read for a tool with a state_url."""
        org_id = agent.org_id
        orc = PVPOrchestrator(self.db)
        tool = await self.tool(org_id, req.tool_name)
        await orc.verify_signed_request(org_id, agent, req)
        enforcement.agent_signed.set(True)
        arguments = req.input
        state_read, state_error = await self._state(agent, tool, arguments, executor, proxy_read)
        check = await orc.check(org_id, req.model_copy(update={
            "action_type": "tool_call", "tool_digest": tool.digest, "signature": None, "pq_signature": None,
            "nonce": None, "issued_at": None}), signed_request=req, digest_by=EXECUTOR, state_read=state_read)

        refusal = None
        if executor == EXECUTOR and await enforcement.enforced(self.db, org_id):
            refusal = Refusal("enforcement.executor_only", "HTTP tool gateway: " + enforcement.REFUSAL)
        elif executor == EXECUTOR and (tool.credential_source or "none") != "none":
            # this server holds no credential (app/pvp/sealed.py): the egress proxy opens it
            refusal = Refusal("gateway.credential_sealed",
                              "HTTP tool gateway: the tool's credential is sealed to the egress proxies; "
                              "call it through an egress proxy")
        elif manifest_digest(definition(tool)) != tool.digest:
            refusal = Refusal("gateway.definition_changed",
                              "HTTP tool gateway: the tool's definition differs from the one pinned (ASI04)")
        problems = argument_problems(tool.input_schema, arguments, tool.url, tool.body_encoding)
        if problems and not refusal:
            refusal = Refusal("gateway.arguments_invalid",
                              "HTTP tool gateway: arguments refused: " + "; ".join(problems[:5]))
        if state_error and not refusal:
            refusal = Refusal("gateway.state_unreadable",
                              f"HTTP tool gateway: the state the call depends on could not be read ({state_error})")
        built = None
        if not refusal:
            try:
                built = build_request(tool, arguments)
            except ValueError as exc:
                refusal = Refusal("gateway.arguments_invalid", f"HTTP tool gateway: arguments refused: {exc}")
        if check.decision != ALLOWED or refusal:
            action = await orc.record_executed(org_id, check, input_data=arguments, output=None,
                                                  duration_ms=None, executed_by=executor, refusal=refusal)
            decision = "pending_approval" if check.decision == PENDING_APPROVAL and not refusal else "denied"
            return {"decision": decision, "reason": refusal or check.reason, "reason_code": action.reason_code,
                    "action_id": action.id, "incident_type": None if refusal else check.incident_type}, None
        return None, (orc, check, tool, built, arguments)

    async def plan(self, agent: Agent, req: PVPActionRequest, proxy,
                   proxy_read: Optional[Tuple[Optional[dict], Optional[str]]] = None) -> Dict[str, Any]:
        """The call an egress proxy is to send (app/pvp/proxy_actions.py): judged
        here as call() judges it; the proxy builds the request itself from the
        pinned definition (proxy/internal/egress/tools.go), adds the
        credential sealed to it and reports back. The arguments are the
        recorded input, as for call().

        A tool with a state_url is not judged until the proxy has read the
        state: the first answer is `state_needed` with what to read (nothing
        is checked or recorded yet, the agent's nonce is not spent), and
        the proxy asks again with what it read (`proxy_read`)."""
        from app.pvp import gateway_state, proxy_actions
        from app.services.agent_rights import own_rights

        if proxy_read is None:
            tool = await self.tool(agent.org_id, req.tool_name)
            if tool.state_url and req.tool_name in set(own_rights(agent).tools) and \
                    not argument_problems(tool.input_schema, req.input, tool.url, tool.body_encoding):
                try:
                    return {"decision": "state_needed", "state_request": gateway_state.http_request(tool, req.input)}
                except gateway_state.StateError as exc:
                    proxy_read = (None, exc.code)
        refused, ctx = await self._judge(agent, req, proxy_actions.EXECUTOR, proxy_read)
        if refused:
            return refused
        _orc, check, tool, _built, arguments = ctx
        await proxy_actions.reserve(self.db, proxy, check.check_id, arguments)
        out = await proxy_actions.allowed(self.db, proxy, check, arguments)
        return {**out, "arguments": arguments, "definition": definition(tool), "digest": tool.digest,
                "permit": check.permit if tool.send_permit and tool.method in BODY_METHODS else None,
                "timeout_seconds": tool.timeout_seconds, "max_response_bytes": tool.max_response_bytes,
                "credential": {"object": "http_tool", "id": tool.id, "source": tool.credential_source or "none",
                               "header": tool.auth_header}}

    async def call(self, agent: Agent, req: PVPActionRequest) -> Dict[str, Any]:
        refused, ctx = await self._judge(agent, req, EXECUTOR)
        if refused:
            return refused
        orc, check, tool, built, arguments = ctx
        org_id = agent.org_id

        started = time.monotonic()
        output = await _send(tool, *built, check.permit)
        duration = int((time.monotonic() - started) * 1000)
        if structure_findings(output, "$.output"):
            output = {"status": output.get("status"),
                      "withheld": sorted({f.code for f in structure_findings(output, "$.output")})}
        action = await orc.record_executed(org_id, check, input_data=arguments, output=output,
                                                   duration_ms=duration, executed_by=EXECUTOR)
        out: Dict[str, Any] = {"decision": "allowed", "reason": check.reason, "action_id": action.id,
                               "status": output.get("status")}
        if "upstream_error" in output:
            out["error"] = output["upstream_error"]
        elif "withheld" in output:
            out["withheld"] = output["withheld"]
        else:
            out["body"] = output.get("body")
        return out

