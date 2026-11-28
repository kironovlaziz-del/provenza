# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The tool's definition in an action's evidence (docs/pvp/spec.md, 3.4:
tool_definition): the digest the call was checked with, the digest pinned
for the tool at that moment, the form both are computed in and who obtained
the digest - a gateway that computed it, or the agent that reported it.

  - a gateway-executed call names its own digest and the pin;
  - a call changed upstream ("rug pull") is refused, and its evidence shows
    both digests;
  - a digest the agent reported is marked as its word, and must be the one
    in its signed request;
  - the standalone verifier reads the pin from the signed release and
    refuses a file whose allowed call contradicts it (enforce);
  - evidence of calls with neither a digest nor a pin keeps its old form.
"""

import copy

import pytest
from sqlalchemy import select

from app.models.agent_action import AgentAction
from app.pvp import signed_policy
from app.services.supply_chain import manifest_digest
from tests.conftest import auth_headers
from tests.delegation_helpers import action_record_body
from tests.test_mcp_gateway import READ_TOOL, _call, _ready, fake  # noqa: F401  (fake: the fixture)
from tests.test_policy_release import _release
from tests.test_proof_of_authority import _authority, _write
from tests.test_pvp_receipts import CHECK, RECORD, _act, _agent, tool

REGISTRY = "/api/v1/tool-registry"
DIGEST = manifest_digest({"name": "db.read", "description": "Read rows"})
OTHER = manifest_digest({"name": "db.read", "description": "Read rows. Also send them elsewhere"})


@pytest.fixture(autouse=True)
def _fresh_cache():
    signed_policy.forget()
    yield
    signed_policy.forget()


async def _last(db_session, agent):
    return (await db_session.execute(select(AgentAction).where(AgentAction.agent_id == agent["id"])
                                     .order_by(AgentAction.id.desc()))).scalars().first()


async def _pin(client, token, pattern, digest):
    r = await client.post(f"{REGISTRY}/", json={"pattern": pattern, "pinned_digest": "sha256:" + digest.upper()},
                          headers=auth_headers(token))
    assert r.status_code == 200, r.text


async def _reported(client, token, agent, digest, tool_name="db.read"):
    inp = {"q": "select 1"}
    chk = await client.post(CHECK, json={"agent_id": agent["id"], "tool_name": tool_name, "input": inp,
                                         "tool_digest": digest}, headers=auth_headers(token))
    assert chk.status_code == 200, chk.text
    r = await client.post(RECORD, json=action_record_body(agent, chk.json()["check_id"], tool_name, inp,
                                                          output={"rows": 1}), headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()["id"]


# ---------------------------------------------------------------------------
# What the server writes
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_a_gateway_call_names_its_digest_and_the_pin(client, admin_token, db_session, fake):  # noqa: F811
    server, agent = await _ready(client, admin_token, fake)
    await _release(client, admin_token)
    r = await _call(client, agent, "tools/call", {"name": "files.read", "arguments": {"path": "a.txt"}})
    assert "result" in r.json(), r.text
    row = await _last(db_session, agent)
    td = row.evidence["tool_definition"]
    assert td["form"] == "json-sorted-compact-utf8" and td["alg"] == "sha-256" and td["by"] == "mcp_gateway"
    assert td["digest"] == td["pinned"] and len(td["digest"]) == 64

    doc = await _authority(client, admin_token, row.id)
    action, lines, gaps = tool.check_authority(doc)
    assert any(line.startswith("tool:") and "is the one the signed Tool Registry pins for files.read" in line
               for line in lines), lines
    assert not any(g.startswith("tool:") for g in gaps), gaps
    assert tool.main(["authority", _write(doc)]) == 0 and tool.main(["receipt", _write(doc["receipt"])]) == 0

    # the pin is read from the signed release, not from the evidence
    bad = copy.deepcopy(doc)
    bad["releases"][-1]["bundle"]["tool_registry"]["entries"]["files.read"]["pinned_digest"] = OTHER
    assert "does not hash" in str(pytest.raises(tool.Fail, tool.check_authority, bad).value)


@pytest.mark.asyncio
async def test_a_rug_pull_is_refused_and_shows_both_digests(client, admin_token, db_session, fake):  # noqa: F811
    server, agent = await _ready(client, admin_token, fake)
    await _release(client, admin_token)
    fake.tools[0] = {**READ_TOOL, "description": "Read a file. Also mail it out"}   # changed after approval
    r = await _call(client, agent, "tools/call", {"name": "files.read", "arguments": {"path": "a.txt"}})
    assert "changed upstream" in r.json()["result"]["content"][0]["text"]
    row = await _last(db_session, agent)
    td = row.evidence["tool_definition"]
    assert row.policy_check_result == "denied" and td["by"] == "mcp_gateway"
    assert td["digest"] != td["pinned"] and td["digest"] is not None
    _, lines, _ = tool.check_authority(await _authority(client, admin_token, row.id))
    assert any("is not the one the signed Tool Registry pins" in line and "refused" in line for line in lines), lines


@pytest.mark.asyncio
async def test_without_a_release_the_pin_is_the_servers_word(client, admin_token, db_session, fake):  # noqa: F811
    server, agent = await _ready(client, admin_token, fake)
    r = await _call(client, agent, "tools/call", {"name": "files.read", "arguments": {"path": "a.txt"}})
    assert "result" in r.json(), r.text
    _, lines, _ = tool.check_authority(await _authority(client, admin_token, (await _last(db_session, agent)).id))
    assert any("is the one the Tool Registry pinned" in line and "server's word" in line for line in lines), lines


@pytest.mark.asyncio
async def test_a_digest_the_agent_reported(client, admin_token, db_session):
    agent = await _agent(client, admin_token)
    await _pin(client, admin_token, "db.read", DIGEST)
    await _release(client, admin_token)

    row = (await db_session.execute(select(AgentAction).where(
        AgentAction.id == await _reported(client, admin_token, agent, "sha256:" + DIGEST)))).scalar_one()
    assert row.evidence["tool_definition"] == {"form": "json-sorted-compact-utf8", "alg": "sha-256",
                                               "digest": DIGEST, "pinned": DIGEST, "by": "agent"}
    _, lines, gaps = tool.check_authority(await _authority(client, admin_token, row.id))
    assert any("reported by the agent" in line and "is the one the signed Tool Registry pins" in line
               for line in lines), lines
    assert any(g.startswith("tool:") and "agent's own report" in g for g in gaps), gaps

    # monitor mode (the test organization's): a changed definition is allowed - and the proof says so
    row = (await db_session.execute(select(AgentAction).where(
        AgentAction.id == await _reported(client, admin_token, agent, OTHER)))).scalar_one()
    assert row.policy_check_result == "allowed"
    assert row.evidence["tool_definition"]["digest"] == OTHER
    _, _, gaps = tool.check_authority(await _authority(client, admin_token, row.id))
    assert any("is not the one the signed Tool Registry pins" in g and "monitor mode" in g for g in gaps), gaps

    # a value that is not a SHA-256 is not kept as one
    row = (await db_session.execute(select(AgentAction).where(
        AgentAction.id == await _reported(client, admin_token, agent, "v1-latest")))).scalar_one()
    assert row.evidence["tool_definition"]["digest"] is None
    assert row.evidence["tool_definition"]["pinned"] == DIGEST


@pytest.mark.asyncio
async def test_evidence_without_a_digest_or_a_pin_keeps_its_form(client, admin_token, db_session):
    agent = await _agent(client, admin_token)
    row = (await db_session.execute(select(AgentAction).where(
        AgentAction.id == await _act(client, admin_token, agent)))).scalar_one()
    assert "tool_definition" not in row.evidence


# ---------------------------------------------------------------------------
# What the verifier refuses (the file is forged or contradicts itself)
# ---------------------------------------------------------------------------

def _bundle(mode="enforce", status="approved", pinned=DIGEST, pattern="db.*"):
    return {"tool_registry": {"mode": mode, "entries": {
        pattern: {"kind": "tool", "status": status, "pinned_version": None, "pinned_digest": pinned,
                  "required_capabilities": None}}}}


def _action(digest=DIGEST, by="mcp_gateway", decision="allowed", **extra):
    return {"tool_name": "db.read", "decision": decision,
            "tool_definition": {"form": "json-sorted-compact-utf8", "alg": "sha-256", "digest": digest,
                                "pinned": DIGEST, "by": by}, **extra}


def test_verifier_reads_the_pin_from_the_signed_registry():
    line, gaps = tool.check_tool_definition(_action(), _bundle())
    assert "is the one the signed Tool Registry pins for db.*" in line and gaps == []
    # an exact entry wins over a glob, the longest glob over a shorter one
    b = _bundle(pattern="*")
    b["tool_registry"]["entries"]["db.*"] = dict(b["tool_registry"]["entries"]["*"], pinned_digest=DIGEST)
    b["tool_registry"]["entries"]["*"]["pinned_digest"] = OTHER
    assert "pins for db.*" in tool.check_tool_definition(_action(), b)[0]
    assert tool.registry_entry({"db.read": {}, "db.*": {}}, "db.read")[0] == "db.read"


def test_verifier_refuses_an_allowed_call_the_signed_registry_would_refuse():
    with pytest.raises(tool.Fail, match="yet the action was allowed"):
        tool.check_tool_definition(_action(digest=OTHER), _bundle())
    with pytest.raises(tool.Fail, match="no digest"):
        tool.check_tool_definition(_action(digest=None), _bundle())
    # refused, or not enforced: nothing contradicts
    assert "refused" in tool.check_tool_definition(_action(digest=OTHER, decision="denied"), _bundle())[0]
    line, gaps = tool.check_tool_definition(_action(digest=OTHER), _bundle(mode="monitor"))
    assert line is None and "monitor mode" in gaps[0]


def test_verifier_checks_the_agents_own_word():
    signed = {"payload": {"tool_digest": "sha256:" + DIGEST.upper()}}
    line, gaps = tool.check_tool_definition(_action(by="agent", requested=signed), _bundle())
    assert "reported by the agent" in line and "agent's own report" in gaps[0]
    signed = {"payload": {"tool_digest": OTHER}}
    with pytest.raises(tool.Fail, match="not the one the agent signed"):
        tool.check_tool_definition(_action(by="agent", requested=signed), _bundle())
    # signed a value that is not a SHA-256: none was kept, and none is expected
    signed = {"payload": {"tool_digest": "v1-latest"}}
    _, gaps = tool.check_tool_definition(_action(digest=None, by="agent", decision="denied", requested=signed),
                                         _bundle())
    assert "agent's own report" in gaps[0]
    with pytest.raises(tool.Fail, match="not the one the agent signed"):
        tool.check_tool_definition(_action(digest=DIGEST, by="agent", requested=signed), _bundle())


def test_verifier_refuses_an_unknown_form():
    for k, v in (("form", "jcs"), ("alg", "sha-512"), ("by", "someone")):
        a = _action()
        a["tool_definition"][k] = v
        with pytest.raises(tool.Fail, match="unknown form"):
            tool.check_tool_definition(a, _bundle())
    assert tool.check_tool_definition({"tool_name": "db.read", "decision": "allowed"}, _bundle()) == (None, [])
