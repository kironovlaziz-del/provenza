# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The state a call depends on, read by the gateway that executes it
(approval vs state, docs/approvals.md#the-state-a-call-depends-on).

An agent can report the state it read (PVPActionRequest.state, by "agent").
For a tool an administrator configured for it, the executor reads it
itself, right before the check, so neither the approval nor the check rests
on the agent's word:

  HTTP tool   `state_url`: a GET on the same origin as the tool, its path
              placeholders ({id}) filled from the call's arguments; with
              `state_pointer` (RFC 6901, e.g. "/status") only that part of
              the JSON answer is the state. Both are part of the tool's
              pinned definition.
  MCP tool    `state_tool`: another tool of the same server, approved,
              served and marked read-only (annotations.readOnlyHint), called
              with the call's arguments its input schema names; its
              structuredContent (else its content) is the state.

Read by this server for tools that take no credential ("http_gateway",
"mcp_gateway"); by the egress proxy that holds the credential otherwise
("egress_proxy": the plan answers `state_needed`, the proxy reads and asks
again with what it read). The state is `{"value": <what was read>}`, at
most MAX_STATE_BYTES of canonical JSON. A state that cannot be read refuses
the call (gateway.state_unreadable): a call whose state is unknown is not
checked against an approval given in another one.
"""

import json
from typing import Any, Dict, Optional, Tuple
from urllib.parse import quote, urlsplit

import httpx

from app.core.outbound import guarded_async_client
from app.pvp.model import _small_state

# what is read of a state answer at most (the state itself is much smaller)
MAX_ANSWER_BYTES = 64 * 1024
MAX_POINTER = 200


class StateError(Exception):
    """The state could not be read: `code` says why, for the refusal."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def wrap(value: Any) -> Dict[str, Any]:
    """The state as checked and approved: {"value": ...}, small and finite."""
    try:
        return _small_state({"value": value})
    except ValueError as exc:
        raise StateError("state.too_large" if "bytes" in str(exc) else "state.not_json") from exc


def pointer_problem(ptr: Optional[str]) -> Optional[str]:
    if ptr is None or ptr == "":
        return None
    if len(ptr) > MAX_POINTER or not ptr.startswith("/"):
        return "state_pointer must be a JSON pointer (RFC 6901) such as /status"
    return None


def resolve(doc: Any, ptr: Optional[str]) -> Any:
    """RFC 6901: the part of `doc` the pointer names."""
    if not ptr:
        return doc
    for raw in ptr[1:].split("/"):
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(doc, dict) and token in doc:
            doc = doc[token]
        elif isinstance(doc, list) and token.isdigit() and (token == "0" or not token.startswith("0")) \
                and int(token) < len(doc):
            doc = doc[int(token)]
        else:
            raise StateError("state.pointer_missing")
    return doc


def same_origin(a: str, b: str) -> bool:
    x, y = urlsplit(a), urlsplit(b)
    return (x.scheme, x.hostname, x.port) == (y.scheme, y.hostname, y.port)


def state_url(template: str, arguments: Dict[str, Any]) -> str:
    """The state URL with its path placeholders filled, one encoded segment each."""
    from app.pvp.http_tools import PLACEHOLDER, placeholders

    used = set(placeholders(template))
    for name in used:
        value = arguments.get(name)
        if isinstance(value, bool) or not isinstance(value, (str, int)) or str(value) in ("", ".", ".."):
            raise StateError("state.argument_missing")
    return PLACEHOLDER.sub(lambda m: quote(str(arguments[m.group(1)]), safe="") if m.group(1) in used
                           else m.group(0), template)


def from_answer(status_code: int, content_type: str, raw: bytes, ptr: Optional[str]) -> Dict[str, Any]:
    if not 200 <= status_code < 300:
        raise StateError(f"state.http_{status_code}")
    if len(raw) > MAX_ANSWER_BYTES:
        raise StateError("state.too_large")
    if "json" not in (content_type or ""):
        raise StateError("state.not_json")
    try:
        doc = json.loads(raw)
    except ValueError:
        raise StateError("state.not_json")
    return wrap(resolve(doc, ptr))


async def read_http(tool, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """This server reads an HTTP tool's state (a tool without a credential)."""
    url = state_url(tool.state_url, arguments)
    try:
        async with guarded_async_client(timeout=float(tool.timeout_seconds)) as client:
            async with client.stream("GET", url, headers={"Accept": "application/json",
                                                          "User-Agent": "provenza-http-gateway/1"}) as resp:
                chunks, size = [], 0
                async for chunk in resp.aiter_bytes():
                    size += len(chunk)
                    if size > MAX_ANSWER_BYTES:
                        raise StateError("state.too_large")
                    chunks.append(chunk)
                return from_answer(resp.status_code, resp.headers.get("content-type", ""), b"".join(chunks),
                                   tool.state_pointer)
    except (httpx.HTTPError, httpx.InvalidURL):
        raise StateError("state.unreachable")


def http_request(tool, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """What an egress proxy reads for an HTTP tool whose credential it holds."""
    return {"kind": "http", "url": state_url(tool.state_url, arguments), "pointer": tool.state_pointer or "",
            "timeout_seconds": tool.timeout_seconds, "max_bytes": MAX_ANSWER_BYTES,
            "credential": {"object": "http_tool", "id": tool.id, "source": tool.credential_source or "none",
                           "header": tool.auth_header}}


def mcp_arguments(state_definition: Dict[str, Any], arguments: Dict[str, Any]) -> Dict[str, Any]:
    """The call's arguments the state tool's input schema names."""
    props = ((state_definition or {}).get("inputSchema") or {}).get("properties") or {}
    return {k: v for k, v in arguments.items() if k in props}


def from_mcp_result(result: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(result, dict) or result.get("isError") is True:
        raise StateError("state.tool_error")
    if "structuredContent" in result:
        return wrap(result["structuredContent"])
    return wrap(result.get("content") or [])


def from_proxy(state: Optional[Dict[str, Any]], error: Optional[str]) -> Tuple[Optional[Dict[str, Any]],
                                                                               Optional[str]]:
    """(the state an egress proxy read, or why it could not) - checked again here."""
    if error:
        return None, error[:60]
    if not isinstance(state, dict) or set(state) != {"value"}:
        return None, "state.malformed"
    try:
        return wrap(state["value"]), None
    except StateError as exc:
        return None, exc.code
