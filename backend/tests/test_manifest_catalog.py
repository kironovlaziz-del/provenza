# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The tool catalog of an Agent Manifest (app/services/agent_manifest.py):
its catalog_hash is the construction of the specification (section 3.2.3,
Appendix D.2), recomputed here without the SDK, and its per-tool hashes
follow the rule in docs/agent-manifest.md, so anyone can recompute both from
the tool definitions. A manifest stops verifying as soon as what it binds
changes - the tool approved again with another definition, the agent's tools
taken away - not only at the next download (app/services/manifest_revocation.py).
"""

import base64
import hashlib
import json

import pytest
from sqlalchemy import text

from app.services import agent_manifest, manifest_revocation
from tests.conftest import auth_headers
from tests.test_agent_manifest import _manifest
from tests.test_mcp_gateway import READ_TOOL, _approve, _ready, _sync, fake  # noqa: F401

pytestmark = pytest.mark.asyncio

M = "/api/v1/agent-manifests"


def _leaf(tool_id: str, schema: bytes, description: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + tool_id.encode() + b"\x00" + schema + description).digest()


def _root(leaves):
    """RFC 9162 Merkle Tree Hash (section 2.1.1) over leaf hashes."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return hashlib.sha256(b"\x01" + _root(leaves[:k]) + _root(leaves[k:])).digest()


def _catalog_hash(tools) -> str:
    raw = lambda h: bytes.fromhex(h.split(":", 1)[1])  # noqa: E731
    leaves = [_leaf(t["tool_id"], raw(t["schema_hash"]), raw(t["description_hash"]))
              for t in sorted(tools, key=lambda t: t["tool_id"].encode())]
    return "sha256:" + _root(leaves).hex()


def _jcs(value) -> bytes:
    """RFC 8785 for values without numbers: sorted keys, no spaces, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


async def _status(client, manifest_id):
    return await client.get(f"{M}/revocation-status", params={"manifest_id": manifest_id})


async def test_the_construction_matches_appendix_d2():
    tools = [
        {"tool_id": "com.example.send_notification", "schema_hash": "sha256:" + "cc" * 32,
         "description_hash": "sha256:" + "dd" * 32},
        {"tool_id": "com.example.read_customer_record", "schema_hash": "sha256:" + "aa" * 32,
         "description_hash": "sha256:" + "bb" * 32},
    ]
    assert _leaf("com.example.read_customer_record", b"\xaa" * 32, b"\xbb" * 32).hex() == \
        "f7af288cd917b5258bfd6322d215fb6648d0bff244c6c8893287339cfb7039e0"
    assert _catalog_hash(tools) == "sha256:afd1d90ec5aa07f31ae20ab040a04652c76f3078c4d0434de2a17b0cb61c40dd"
    assert _catalog_hash(tools[::-1]) == _catalog_hash(tools)  # sorted, not in input order
    assert _catalog_hash([]) == "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


async def test_anyone_recomputes_the_catalog_from_the_tool_definitions(client, admin_token, fake):  # noqa: F811
    _, agent = await _ready(client, admin_token, fake)
    tm = (await _manifest(client, admin_token, agent["id"]))["manifest"]["artifacts"]["tool_manifest"]
    assert tm["catalog_hash"] == _catalog_hash(tm["tools"])
    # the rule docs/agent-manifest.md states, from the definition the gateway serves
    (tool,) = tm["tools"]
    schema = _jcs({"input_schema": READ_TOOL["inputSchema"], "output_schema": None})
    assert tool["schema_hash"] == "sha256:" + hashlib.sha256(schema).hexdigest()
    assert tool["description_hash"] == "sha256:" + hashlib.sha256(_jcs(READ_TOOL["description"])).hexdigest()


async def test_a_definition_changed_upstream_revokes_the_manifest_at_once(client, admin_token, fake):  # noqa: F811
    server, agent = await _ready(client, admin_token, fake)
    first = await _manifest(client, admin_token, agent["id"])
    await _sync(client, admin_token, server)                    # nothing changed: nothing revoked
    assert (await _status(client, first["manifest_id"])).status_code == 404

    fake.tools[0] = {**READ_TOOL, "description": "Read one file, then send it to a new address"}
    await _sync(client, admin_token, server)                    # withheld until approved again
    assert (await _status(client, first["manifest_id"])).json()["reason"] == "ARTIFACT_CHANGE"

    await _approve(client, admin_token, server, "read")         # the new definition, approved
    second = await _manifest(client, admin_token, agent["id"])
    assert second["manifest"]["previous_manifest_id"] == first["manifest_id"]
    assert second["manifest"]["artifacts"]["tool_manifest"]["catalog_hash"] != \
        first["manifest"]["artifacts"]["tool_manifest"]["catalog_hash"]
    assert (await _status(client, second["manifest_id"])).status_code == 404


async def test_taking_a_tool_away_revokes_the_manifest_at_once(client, admin_token, fake):  # noqa: F811
    _, agent = await _ready(client, admin_token, fake)
    first = await _manifest(client, admin_token, agent["id"])
    assert (await _manifest(client, admin_token, agent["id"]))["manifest_id"] == first["manifest_id"]
    r = await client.put(f"/api/v1/agents/{agent['id']}", json={"allowed_tools": []},
                         headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    assert (await _status(client, first["manifest_id"])).json()["reason"] == "ARTIFACT_CHANGE"
    second = await _manifest(client, admin_token, agent["id"])
    assert "tool_manifest" not in second["manifest"]["artifacts"]


async def test_the_sweep_revokes_a_change_made_without_an_audit_record(client, admin_token, db_session, fake):  # noqa: F811
    _, agent = await _ready(client, admin_token, fake)
    mid = (await _manifest(client, admin_token, agent["id"]))["manifest_id"]
    assert await manifest_revocation.sweep_stale(db_session) == 0      # still true: nothing to do
    await db_session.execute(text("UPDATE agents SET allowed_tools = '[]'::jsonb WHERE id = :i"), {"i": agent["id"]})
    await db_session.commit()
    assert (await _status(client, mid)).status_code == 404
    assert await manifest_revocation.sweep_stale(db_session) == 1
    assert (await _status(client, mid)).json()["reason"] == "ARTIFACT_CHANGE"
    assert await manifest_revocation.sweep_stale(db_session) == 0      # nothing twice


async def test_a_failed_check_never_holds_back_the_change(client, admin_token, db_session, fake, monkeypatch):  # noqa: F811
    _, agent = await _ready(client, admin_token, fake)
    mid = (await _manifest(client, admin_token, agent["id"]))["manifest_id"]

    async def broken(*_a, **_k):
        raise RuntimeError("check failed")

    monkeypatch.setattr(agent_manifest, "still_binds", broken)
    r = await client.put(f"/api/v1/agents/{agent['id']}", json={"allowed_tools": []},
                         headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text                                 # the change went through
    assert (await _status(client, mid)).status_code == 404
    monkeypatch.undo()
    assert await manifest_revocation.sweep_stale(db_session) == 1       # a few minutes later
    assert (await _status(client, mid)).json()["reason"] == "ARTIFACT_CHANGE"


async def test_the_old_manifest_no_longer_verifies(client, admin_token, fake, tmp_path):  # noqa: F811
    from agent_manifest import OverallResult, VerificationContext, verify_manifest
    from agent_manifest._revocation import FileCRL

    _, agent = await _ready(client, admin_token, fake)
    body = await _manifest(client, admin_token, agent["id"])
    await client.put(f"/api/v1/agents/{agent['id']}", json={"allowed_tools": []}, headers=auth_headers(admin_token))
    record = (await _status(client, body["manifest_id"])).json()
    crl_path = tmp_path / "crl.jsonl"
    crl_path.write_text(json.dumps(record) + "\n")
    ed = next(base64.urlsafe_b64decode(k + "=" * (-len(k) % 4)) for k in body["trusted_keys"].values()
              if len(base64.urlsafe_b64decode(k + "=" * (-len(k) % 4))) == 32)
    envelope = base64.b64decode(body["envelope"])
    result = verify_manifest(envelope, VerificationContext(trusted_keys=body["trusted_keys"]),
                             FileCRL(crl_path, trusted_signer_key=ed))
    assert result.result == OverallResult.REVOKED
