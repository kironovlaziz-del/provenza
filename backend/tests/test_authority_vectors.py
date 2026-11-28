# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
sdk/testdata/authority-vectors.json and sdk/testdata/authority/: sample
Proof of Authority files, a completeness report and an egress proxy's
witnessed receipt (docs/proof-of-authority.md), each with the verdict a
verifier must reach and why - made by this server, with test keys, the way
it makes them for an organization.

Every case reaches its verdict, for its reason, in the standalone
tools/provenza_audit.py through tools/audit_vectors.py (the runner others
use with their own verifier: --exec). The samples are made once and
committed (keys are random); to make them again, from backend/:

    PROVENZA_WRITE_AUTHORITY_VECTORS=1 python -m pytest tests/test_authority_vectors.py -k generate
"""

import copy
import json
import os
import time
from pathlib import Path

import pytest
from sqlalchemy import select

from app.core.agent_signing import content_hash, key_fingerprint
from app.models.agent_action import AgentAction
from app.pvp import seal as seals
from app.pvp import signed_policy
from tests import forgery
from tests.conftest import auth_headers
from tests.delegation_helpers import delegation_body
from tests.test_audit_vectors import runner
from tests.test_mcp_gateway import _call, _ready, fake  # noqa: F401  (fake: the fixture)
from tests.test_policy_release import _release
from tests.test_proof_of_authority import _authority
from tests.test_pvp_receipts import _act, _agent, tool

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "sdk" / "testdata" / "authority-vectors.json"
SAMPLES = ROOT / "sdk" / "testdata" / "authority"
FORMAT = "provenza.authority.vectors/1"
WRITE = os.environ.get("PROVENZA_WRITE_AUTHORITY_VECTORS") == "1"
# the valid samples, as files of their own (each is also a case below)
SAMPLE_FILES = {
    "authority/task-mcp-signed": "proof-of-authority-mcp-task.json",
    "authority/approved": "proof-of-authority-approved.json",
    "authority/delegated": "proof-of-authority-delegated.json",
    "receipt/proxy-witness": "receipt-proxy-witness.json",
    "authority/proxy-witness": "proof-of-authority-proxy-witness.json",
    "completeness/agent-period": "completeness.json",
}


@pytest.fixture(autouse=True)
def _fresh_cache():
    signed_policy.forget()
    yield
    signed_policy.forget()


def _load():
    return json.loads(VECTORS.read_text(encoding="utf-8")) if VECTORS.exists() else {"cases": []}


V = _load()
CASES = {c["name"]: c for c in V["cases"]}


# ---------------------------------------------------------------------------
# The committed vectors
# ---------------------------------------------------------------------------

@pytest.mark.skipif(WRITE, reason="generating")
@pytest.mark.parametrize("name", list(CASES))
def test_the_offline_verifier_reaches_each_verdict(name):
    case = CASES[name]
    got, out = runner.run_case(case, tool=runner._tool())
    assert got == case["expect"], out
    if case["expect"] == "not_verified":
        assert case.get("reason") and case["reason"] in out, out


@pytest.mark.skipif(WRITE, reason="generating")
def test_the_sample_files_are_the_valid_cases():
    assert V["format"] == FORMAT
    for name, file in SAMPLE_FILES.items():
        assert CASES[name]["expect"] == "verified"
        assert json.loads((SAMPLES / file).read_text(encoding="utf-8")) == CASES[name]["document"], file


@pytest.mark.skipif(WRITE, reason="generating")
def test_every_valid_sample_verifies_fully_and_names_its_links():
    """The valid samples prove every link: no gaps (--require-full), and the
    Proof of Authority lines a reader is shown are all there."""
    full = CASES["authority/task-mcp-signed"]
    action, lines, gaps = tool.check_authority(full["document"], tool.Trust(full["args"]["fingerprint"]),
                                               full["args"]["agent_fingerprint"], full["args"]["passkey"])
    assert gaps == []
    heads = [line.split(":")[0] for line in lines]
    for head in ("task", "policy", "rights", "tool", "delegation", "agent", "record"):
        assert head in heads, lines
    assert action["tool_definition"]["by"] == "mcp_gateway"
    assert action["tool_definition"]["digest"] == action["tool_definition"]["pinned"]
    paid = CASES["authority/approved"]["document"]["receipt"]["action"]
    assert paid["reason_code"] == "approval.granted"
    assert [(c["arg"], c["outcome"]) for c in paid["checked"]] == [("amount", "held"), ("currency", "held")]
    witness = CASES["receipt/proxy-witness"]["document"]["action"]["witness"]
    assert witness["statement"]["type"] == "provenza.proxy.receipt"


# ---------------------------------------------------------------------------
# Making them
# ---------------------------------------------------------------------------

def _case(name, command, args, document, expect="verified", reason=None, why=""):
    c = {"name": name, "command": command, "args": args, "expect": expect, "why": why, "document": document}
    if reason is not None:
        c["reason"] = reason
    return c


def _reason(case):
    """The verifier's own words for a failing case: what it must say again."""
    got, out = runner.run_case(case, tool=runner._tool())
    assert got == "not_verified", (case["name"], out)
    line = next(x for x in out.splitlines() if x.startswith("NOT VERIFIED") or x.startswith("not proven"))
    return line.split("  ", 1)[1] if line.startswith("NOT VERIFIED") else line


async def _registry(client, token, mode, *patterns):
    r = await client.put("/api/v1/tool-registry/settings", json={"mode": mode}, headers=auth_headers(token))
    assert r.status_code == 200, r.text
    for p in patterns:
        r = await client.post("/api/v1/tool-registry/", json={"pattern": p}, headers=auth_headers(token))
        assert r.status_code == 200, r.text


async def _last(db_session, agent):
    return (await db_session.execute(select(AgentAction).where(AgentAction.agent_id == agent["id"])
                                     .order_by(AgentAction.id.desc()))).scalars().first()


@pytest.mark.skipif(not WRITE, reason="set PROVENZA_WRITE_AUTHORITY_VECTORS=1 to make the samples again")
@pytest.mark.asyncio
async def test_generate(client, admin_token, approver_token, db_session, org_and_users, fake):  # noqa: F811
    from tests import signer
    from tests.test_egress_proxy import P, _check as _proxy_check, _px, _redeem, _setup, charge
    from tests.test_proxy_witness import _fields, _registered
    from tests.test_signed_approvals import _check as _pay_check, _gate, _record
    from tests.test_signed_approvals import _agent as _paying_agent
    from tests.test_task_mandates import _give, _signed_header

    org_id = org_and_users["org"].id
    since = int(time.time()) - 5

    # -- the organization: a Tool Registry that enforces, a signed policy release
    await _registry(client, admin_token, "enforce", "db.read", "payments.charge")
    server, worker = await _ready(client, admin_token, fake)          # MCP tool files.read, pinned
    await _gate(client, admin_token)                                   # payments.charge needs a person
    payer = await _paying_agent(client, admin_token)
    r = await client.post("/api/v1/agents/policies/", json={      # and at most 1000 EUR or USD, checked
        "name": "payment limits", "agent_id": payer["id"], "priority": 100, "rules": {"argument_rules": [
            {"tool": "payments.*", "arg": "amount", "op": "max", "value": 1000, "effect": "deny"},
            {"tool": "payments.*", "arg": "currency", "op": "in", "value": ["EUR", "USD"], "effect": "deny"}]}},
        headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    lead, helper = await _agent(client, admin_token), await _agent(client, admin_token)
    _, proxy, billing = await _setup(client, admin_token)              # egress route stripe, a proxy
    proxy_key = await _registered(client, proxy)
    await signer.signer(client, approver_token)                        # in the manifest: admin and approver
    await _release(client, admin_token)

    # -- 1. a task a person gave, an MCP call the agent signed for it, through the gateway
    r, _, _ = await _give(client, admin_token, worker["id"], task="Summarize the October report",
                          tools=["files.read"])
    assert r.status_code == 200, r.text
    args = {"path": "reports/october.txt"}
    r = await _call(client, worker, "tools/call", {"name": "files.read", "arguments": args},
                    headers={"X-Provenza-Action": _signed_header(worker, "files.read", args, r.json()["id"])})
    assert "result" in r.json(), r.text
    full = await _authority(client, admin_token, (await _last(db_session, worker)).id)
    await seals.seal_org(db_session, org_id)

    # the same agent without agent mode: only its API key identified it
    r = await _call(client, worker, "tools/call", {"name": "files.read", "arguments": {"path": "notes.txt"}})
    assert "result" in r.json(), r.text
    unsigned = await _authority(client, admin_token, (await _last(db_session, worker)).id)
    await seals.seal_org(db_session, org_id)

    # -- 2. a payment a person approved with their passkey
    inp = {"amount": 240, "currency": "EUR", "customer": "cus_1042"}
    chk = await _pay_check(client, admin_token, payer, inp)
    held = await _record(client, admin_token, payer, chk["check_id"], inp)
    assert (await signer.approve(client, approver_token, held["id"], content_hash(inp))).status_code == 200
    chk = await _pay_check(client, admin_token, payer, inp)
    assert chk["decision"] == "allowed", chk
    approved = await _authority(client, admin_token,
                                (await _record(client, admin_token, payer, chk["check_id"], inp))["id"])

    # -- 3. a delegated action
    r = await client.post(f"/api/v1/agents/{lead['id']}/delegate",
                          json=delegation_body(lead, helper["id"], "read the invoices table", ["read"],
                                               tools=["db.read"]), headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    delegated = await _authority(client, admin_token, await _act(client, admin_token, helper,
                                                                 inp={"q": "select * from invoices"},
                                                                 chain_id=r.json()["chain_id"]))

    # -- 4. a call the egress proxy sent with the credential it holds, and its signed receipt
    chk = await _proxy_check(client, billing, charge())
    assert (await _redeem(client, proxy, chk["check_id"], charge())).json()["allowed"]
    output = {"status": 200, "response_sha256": "5f" * 32, "response_bytes": 512}
    done = await client.post(f"{P}/complete", json={"check_id": chk["check_id"], **output,
                                                   "receipt": proxy_key.receipt(**_fields(chk, billing, charge(),
                                                                                          output))},
                             headers=_px(proxy))
    assert done.status_code == 200, done.text
    witnessed = (await client.get(f"/api/v1/pvp/receipts/{done.json()['action_id']}",
                                  headers=auth_headers(admin_token))).json()
    witnessed_authority = await _authority(client, admin_token, done.json()["action_id"])

    # -- 5. every action of the MCP agent over the period
    await _call(client, worker, "tools/call", {"name": "files.read", "arguments": {"path": "summary.txt"}})
    r = await client.get("/api/v1/pvp/completeness", params={"agent_id": worker["id"], "since": since,
                                                              "until": int(time.time()) + 5},
                         headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    complete = r.json()

    # -- the trust anchors an outsider is given
    _, _, audit_fp = tool.check_receipt(full["receipt"], tool.Trust())
    _, signed = tool.check_release(full["releases"][-1])
    admin_fp = next(iter(signed.values()))
    approver_fp = tool.passkey_fingerprint(approved["receipt"]["approval"]["passkey"]["public_key"])
    agent_fp = tool.fingerprint(worker["public_key"], worker.get("pq_public_key"))
    proxy_fp = key_fingerprint(proxy_key.public)
    keys = {"audit": audit_fp, "administrator_passkey": admin_fp, "approver_passkey": approver_fp,
            "agent": agent_fp, "proxy": proxy_fp}
    trust = {"fingerprint": [audit_fp]}

    cases = [
        _case("authority/task-mcp-signed", "authority",
              {**trust, "passkey": [admin_fp], "agent_fingerprint": agent_fp, "require_full": True}, full,
              why="every link proven: the task an administrator signed, the signed release and the agent's "
                  "rights and key in it, the MCP tool's definition the gateway hashed against the pin in the "
                  "release, the agent's signed request for this call, the sealed record"),
        _case("authority/approved", "authority", {**trust, "passkey": [admin_fp], "require_full": True}, approved,
              why="a payment held for a person, approved with the approver's passkey listed in the signed "
                  "manifest; the agent signed its record. Its evidence names the reason (approval.granted) and "
                  "the argument rules checked (amount, currency), without the values"),
        _case("authority/delegated", "authority", {**trust, "require_full": True}, delegated,
              why="an agent acting in a delegation chain: the hop is signed by the delegating agent's key, "
                  "listed in the signed manifest"),
        _case("receipt/proxy-witness", "receipt", {**trust, "proxy_fingerprint": [proxy_fp]}, witnessed,
              why="an egress proxy sent the call with the credential it holds; its own signed receipt names "
                  "exactly the recorded action (assurance: the executor's witness)"),
        _case("completeness/agent-period", "completeness", {**trust, "require_full": True}, complete,
              why="every action of one agent over a period: chained seals, each in the signed audit log"),
        _case("authority/unsigned-call-has-gaps", "authority", dict(trust), unsigned,
              why="the agent did not sign this MCP call (no agent mode): verified, and the missing link is "
                  "reported as not proven"),
        _case("authority/proxy-witness", "authority", {**trust, "passkey": [admin_fp]}, witnessed_authority,
              why="the call the egress proxy sent: its receipt is signed with the proxy key the signed manifest "
                  "lists"),
        _case("authority/release-re-signed-without-pin", "authority", dict(trust),
              forgery.resign_first_release(full),
              why="a LIMIT, shown on purpose: the file's first release made again by someone with a passkey of "
                  "their own verifies when no --passkey is given - the first release's quorum is whoever signed "
                  "it. Pin the administrators' passkeys (--passkey): see authority/release-re-signed-with-pin"),
    ]

    def bad(name, base, change, why, args=None, command="authority"):
        doc = copy.deepcopy(base)
        change(doc)
        c = _case(name, command, args if args is not None else dict(trust), doc, "not_verified", why=why)
        c["reason"] = _reason(c)
        cases.append(c)

    def put(path, value):
        def change(doc):
            node = doc
            for k in path[:-1]:
                node = node[k]
            if value is DELETE:
                del node[path[-1]]
            else:
                node[path[-1]] = value(node[path[-1]]) if callable(value) else value
        return change

    DELETE = object()
    a = ["receipt", "action"]
    rel = ["releases", -1, "bundle"]
    bad("authority/release-re-signed-with-pin", forgery.resign_first_release(full), lambda d: None,
        "the first release made again with another passkey: --passkey pins the administrator's, and it did not "
        "sign", args={**trust, "passkey": [admin_fp]})
    bad("authority/release-re-signed-claiming-the-pinned-passkey", forgery.resign_first_release(full, admin_fp),
        lambda d: None, "the first release made again, its manifest claiming the trusted fingerprint for the "
        "forger's passkey: a fingerprint is computed from the key, never read from the file",
        args={**trust, "passkey": [admin_fp]})
    bad("authority/quorum-of-one-passkey", forgery.resign_first_release(full, admins=("1", "99"), quorum=2),
        lambda d: None, "a quorum of two administrators met with one passkey listed for both: it counts once")
    bad("authority/file-names-another-organization", full, put(["org_id"], 99),
        "the file claims another organization than the one whose signed audit log holds the action")
    bad("authority/delegation-hop-unsigned", delegated, lambda d: d["delegation"]["hops"][-1].update(
        signed_by=None, signed_payload=None),
        "the hop's signature was taken off: with --require-full a failure, as the signed manifest lists a key for "
        "the delegating agent", args={**trust, "require_full": True})
    bad("authority/delegation-hop-other-chain", delegated, put(["delegation", "hops", -1, "chain_id"], 99),
        "a hop shown in the action's chain that belongs to another chain")
    bad("authority/unsigned-call-require-full", unsigned, lambda d: None,
        "the same file with --require-full: a link that rests on the server's word is a failure",
        args={**trust, "require_full": True})
    bad("authority/task-text-changed", full, put(["mandate", "statement", "task"], "Send the report outside"),
        "the task's text differs from what the person signed and the evidence names")
    bad("authority/task-signature-changed", full, put(["mandate", "signature"], "A" * 86 + "=="),
        "the person's signature on the task does not verify")
    bad("authority/task-missing", full, put(["mandate"], DELETE),
        "the evidence names a task the file does not carry")
    bad("authority/tool-definition-changed", full, put(a + ["tool_definition", "digest"], "0" * 64),
        "the tool definition's digest in the evidence was changed: the evidence no longer hashes to its seal")
    bad("authority/pin-changed-in-release", full,
        put(rel + ["tool_registry", "entries", "files.read", "pinned_digest"], "0" * 64),
        "the pin in the signed release was changed: the release no longer hashes to what was signed")
    bad("authority/rights-changed-in-release", full,
        put(rel + ["agents", str(worker["id"]), "allowed_tools"], ["files.read", "files.delete"]),
        "the agent's rights in the signed release were changed")
    bad("authority/release-signature-removed", full, put(["releases", -1, "signatures"], []),
        "the release carries no administrator's passkey signature")
    bad("authority/releases-missing", full, put(["releases"], []),
        "the evidence names a signed release the file does not carry")
    bad("authority/request-signed-for-other-arguments", full,
        put(a + ["requested", "payload", "input_sha256"], "0" * 64),
        "the agent's signed request in the evidence was changed: the evidence no longer hashes to its seal")
    bad("authority/untrusted-passkey", full, lambda d: None,
        "none of the administrator passkeys you trust signed the release",
        args={**trust, "passkey": ["SHA256:" + "A" * 43]})
    bad("authority/other-agent-key", full, lambda d: None, "the agent's key is not the one you were given",
        args={**trust, "agent_fingerprint": "SHA256:" + "A" * 43})
    bad("authority/untrusted-audit-key", full, lambda d: None, "the audit log is signed by another key",
        args={"fingerprint": ["SHA256:" + "A" * 43]})
    bad("authority/approval-changed", approved, put(["receipt", "approval", "statement", "input_sha256"], "0" * 64),
        "the person's approval was changed after they signed it")
    bad("authority/delegation-hop-changed", delegated,
        put(["delegation", "hops", 0, "signed_payload", "task"], "drop the invoices table"),
        "the delegation hop differs from what the delegating agent signed")
    bad("receipt/witness-changed", witnessed, put(["action", "witness", "statement", "output_sha256"], "0" * 64),
        "the proxy's receipt in the evidence was changed: the evidence no longer hashes to its seal",
        args={**trust, "proxy_fingerprint": [proxy_fp]}, command="receipt")
    bad("receipt/other-proxy-key", witnessed, lambda d: None, "the receipt is signed by another proxy key",
        args={**trust, "proxy_fingerprint": ["SHA256:" + "A" * 43]}, command="receipt")

    def drop_action(doc):
        seal = next(s for s in doc["seals"] if len(s["members"]) > 1)
        seal["members"] = seal["members"][1:]

    bad("completeness/action-dropped", complete, drop_action, "an action was left out of a seal",
        command="completeness")
    bad("completeness/action-changed", complete, put(["seals", 0, "members", 0, "decision"], "denied"),
        "an action's decision was changed", command="completeness")
    if len(complete["seals"]) >= 3:
        bad("completeness/seal-dropped", complete, lambda d: d["seals"].pop(1),
            "a whole seal was left out of the chain", command="completeness")

    for c in cases:
        if c["expect"] == "verified":
            got, out = runner.run_case(c, tool=runner._tool())
            assert got == "verified", (c["name"], out)

    vectors = {
        "comment": "made by this server with test keys (backend/tests/test_authority_vectors.py, "
                   "PROVENZA_WRITE_AUTHORITY_VECTORS=1); checked by the same test; run with "
                   "tools/audit_vectors.py sdk/testdata/authority-vectors.json - keys are random, the file is made "
                   "once. keys: the trust anchors an outsider is given (docs/proof-of-authority.md#check-it)",
        "format": FORMAT,
        "keys": keys,
        "cases": cases,
    }
    VECTORS.write_text(json.dumps(vectors, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    SAMPLES.mkdir(exist_ok=True)
    by_name = {c["name"]: c for c in cases}
    for name, file in SAMPLE_FILES.items():
        (SAMPLES / file).write_text(json.dumps(by_name[name]["document"], indent=1, ensure_ascii=False) + "\n",
                                    encoding="utf-8")
