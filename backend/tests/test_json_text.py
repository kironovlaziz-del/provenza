# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Every incoming JSON body is text (app/core/json_text.py): a lone UTF-16
surrogate is refused with 422 at the door, on any route, instead of failing
later as a server error; a surrogate pair, plain text and bodies that are not
JSON are left alone.
"""

import json

import pytest

from app.core.json_text import lone_surrogate, refusal
from tests.conftest import auth_headers

pytestmark = pytest.mark.asyncio

REGISTER = '{"name": "%s", "agent_type": "custom", "capabilities": [], "allowed_tools": [], ' \
           '"allowed_models": [], "max_delegation_depth": 1}'


async def test_the_check():
    assert refusal(b'{"a": "plain"}') is None
    assert refusal('{"a": "smile \\ud83d\\ude00"}'.encode()) is None        # a pair is one character
    assert refusal('{"a": "\\u00e9t\\u00e9"}'.encode()) is None
    assert refusal(b'{"a": "\\ud800"}') == "$.a"
    assert refusal(b'{"a": ["x", {"b": "\\udfff!"}]}') == "$.a[1].b"
    assert refusal(b'{"\\ud800": 1}') == "$"
    assert refusal(b'{"a": "\\\\ud800"}') is None                            # an escaped backslash, then text
    assert refusal(b'{"a": "\\ud800"') is None                               # not JSON: the route refuses it
    assert lone_surrogate(["ok", 1, None, {"k": "\udc00"}]) == "$[3].k"


async def _post(client, token, path, body):
    return await client.post(path, content=body.encode(), headers={**auth_headers(token),
                                                                   "Content-Type": "application/json"})


async def test_a_lone_surrogate_is_refused_on_any_route(client, admin_token):
    r = await _post(client, admin_token, "/api/v1/agents/register", REGISTER % "bot-\\ud800")
    assert r.status_code == 422 and r.json()["detail"] == {"code": "request.invalid_text",
                                                           "context": {"path": "$.name"}}
    r = await _post(client, admin_token, "/api/v1/agents/policies/",
                    json.dumps({"name": "p", "rules": {}, "priority": 1}).replace('"p"', '"p\\udc00"'))
    assert r.status_code == 422 and r.json()["detail"]["code"] == "request.invalid_text"
    # charset parameters and +json types are JSON too
    r = await client.post("/api/v1/agents/register", content=(REGISTER % "x\\ud800").encode(),
                          headers={**auth_headers(admin_token), "Content-Type": "application/json; charset=utf-8"})
    assert r.status_code == 422


async def test_real_text_still_passes(client, admin_token):
    r = await _post(client, admin_token, "/api/v1/agents/policies/",
                    '{"name": "smile \\ud83d\\ude00 \\u00e9t\\u00e9", "rules": {}, "priority": 1}')
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "smile \U0001F600 \u00e9t\u00e9"
