# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""A delegation chain bound to its first hop (app/pvp/chain_bind.py): the
chain keeps the first hop's hash, the root agent signs which chain that hop
started, and both are written into the audit log."""

import hashlib
import secrets
import time

import pytest
from sqlalchemy import select

from app.core.agent_signing import canonical_bytes
from app.models.audit_log import AIAuditLog
from app.models.delegation import DelegationChain, DelegationHop
from tests.conftest import auth_headers
from tests.delegation_helpers import chain_bind_body, delegation_body


async def _register(client, token, name):
    r = await client.post("/api/v1/agents/register",
                          json={"name": f"{name}-{secrets.token_hex(3)}", "agent_type": "custom",
                                "capabilities": ["read"], "max_delegation_depth": 3},
                          headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


async def _chain(client, token):
    lead = await _register(client, token, "lead")
    helper = await _register(client, token, "helper")
    r = await client.post(f"/api/v1/agents/{lead['id']}/delegate",
                          json=delegation_body(lead, helper["id"], "summarize", ["read"]), headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return lead, helper, r.json()


def _bind(client, token, agent, chain_id, body):
    return client.post(f"/api/v1/agents/{agent['id']}/delegation-chains/{chain_id}/bind", json=body,
                       headers=auth_headers(token))


@pytest.mark.asyncio
async def test_a_chain_is_bound_to_its_first_hop(client, admin_token, db_session):
    lead, helper, out = await _chain(client, admin_token)
    chain_id, root = out["chain_id"], out["chain_root"]
    hop = (await db_session.execute(select(DelegationHop).where(DelegationHop.chain_id == chain_id))).scalar_one()
    # the chain's identity is its first hop's hash - what the agent signed
    assert root == hashlib.sha256(canonical_bytes(hop.signed_payload)).hexdigest()

    r = await _bind(client, admin_token, lead, chain_id, chain_bind_body(lead, chain_id, root))
    assert r.status_code == 200, r.text
    assert r.json()["chain_root"] == root and r.json()["bound_at"]
    chain = await db_session.get(DelegationChain, chain_id)
    await db_session.refresh(chain)
    assert chain.bind_statement["chain_root"] == root and chain.bind_public_key == hop.signer_public_key

    # both moments are in the audit log, with the hash
    logs = (await db_session.execute(select(AIAuditLog).where(
        AIAuditLog.entity_type == "delegation_chain", AIAuditLog.entity_id == chain_id)
        .order_by(AIAuditLog.id))).scalars().all()
    assert [(row.action, (row.metadata_json or {}).get("root_sha256")) for row in logs] == \
        [("started", root), ("bound", root)]

    # once only
    r = await _bind(client, admin_token, lead, chain_id, chain_bind_body(lead, chain_id, root))
    assert r.status_code == 409 and "already_bound" in r.text

    # a hop further down the chain is no new chain: no new root, nothing to bind
    third = await _register(client, admin_token, "third")
    r = await client.post(f"/api/v1/agents/{helper['id']}/delegate",
                          json=delegation_body(helper, third["id"], "part", ["read"], chain_id=chain_id),
                          headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    assert r.json()["chain_root"] == root


@pytest.mark.asyncio
async def test_what_is_refused(client, admin_token):
    lead, helper, out = await _chain(client, admin_token)
    chain_id, root = out["chain_id"], out["chain_root"]

    # not the root agent - even with its own valid signature
    r = await _bind(client, admin_token, helper, chain_id, chain_bind_body(helper, chain_id, root))
    assert r.status_code == 403 and "not_root" in r.text
    # another first hop
    r = await _bind(client, admin_token, lead, chain_id, chain_bind_body(lead, chain_id, "ab" * 32))
    assert r.status_code == 409 and "root_mismatch" in r.text
    # signed by another key
    forged = chain_bind_body(helper, chain_id, root, agent_id=lead["id"])
    r = await _bind(client, admin_token, lead, chain_id, forged)
    assert r.status_code == 401 and "invalid_signature" in r.text
    # old
    r = await _bind(client, admin_token, lead, chain_id,
                    chain_bind_body(lead, chain_id, root, issued_at=int(time.time()) - 3600))
    assert r.status_code == 401 and "stale" in r.text
    # a chain that does not exist
    r = await _bind(client, admin_token, lead, chain_id + 1000, chain_bind_body(lead, chain_id + 1000, root))
    assert r.status_code == 404
    # malformed
    r = await _bind(client, admin_token, lead, chain_id, {**chain_bind_body(lead, chain_id, root), "chain_root": "x"})
    assert r.status_code == 422
    # and none of it bound the chain: the root agent still can
    r = await _bind(client, admin_token, lead, chain_id, chain_bind_body(lead, chain_id, root))
    assert r.status_code == 200, r.text


@pytest.mark.asyncio
async def test_a_replayed_statement_is_refused(client, admin_token):
    lead, helper, out = await _chain(client, admin_token)
    # a nonce this agent already signed with (here: a delegation of its own)
    spent = secrets.token_hex(16)
    r = await client.post(f"/api/v1/agents/{lead['id']}/delegate",
                          json=delegation_body(lead, helper["id"], "again", ["read"], nonce=spent),
                          headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    r = await _bind(client, admin_token, lead, out["chain_id"],
                    chain_bind_body(lead, out["chain_id"], out["chain_root"], nonce=spent))
    assert r.status_code == 409 and "replayed" in r.text
