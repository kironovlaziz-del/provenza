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

import base64
import copy
import hashlib
import json
import os
import time
from collections import Counter
from pathlib import Path

import pytest
from sqlalchemy import select

from app.core.agent_signing import content_hash, key_fingerprint
from app.models.agent_action import AgentAction
from app.pvp import seal as seals
from app.pvp import signed_policy
from tests import forgery
from tests.conftest import auth_headers
from tests.delegation_helpers import chain_bind_body, delegation_body
from tests.test_audit_vectors import runner
from tests.test_mcp_gateway import _agent as _mcp_agent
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
    "authority/added-signed": "proof-of-authority-agent-added.json",
    "authority/two-releases": "proof-of-authority-two-releases.json",
    "receipt/allowed": "receipt-allowed.json",
    "receipt/denied": "receipt-denied.json",
    "receipt/missing-authority": "receipt-missing-authority.json",
}
# every key the samples are made with comes from a published seed:
# seed = SHA-256(SEED_PREFIX + "/" + kind + "/" + n), the n-th key of its kind
SEED_PREFIX = "provenza authority vectors v1"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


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


@pytest.mark.skipif(WRITE, reason="generating")
def test_the_samples_readme_shows_what_the_verifier_says():
    """sdk/testdata/authority/README.md quotes the audit key and the first two
    lines the verifier prints for the allowed, denied and missing-authority
    receipts: both must stay true when the samples are made again."""
    import subprocess
    import sys
    readme = (SAMPLES / "README.md").read_text(encoding="utf-8")
    assert V["keys"]["audit"] in readme
    for name in ("receipt/allowed", "receipt/denied", "receipt/missing-authority"):
        done = subprocess.run([sys.executable, str(ROOT / "tools" / "provenza_audit.py"), "receipt",
                               str(SAMPLES / SAMPLE_FILES[name]), "--fingerprint", V["keys"]["audit"]],
                              capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stdout + done.stderr
        head = "\n".join(done.stdout.splitlines()[:2])
        assert head in readme, head
        if name == "receipt/denied":     # the main README shows this one
            main = (ROOT / "README.md").read_text(encoding="utf-8")
            assert head in main and V["keys"]["audit"] in main, head
    allowed, denied, refused = (CASES[n]["document"]["action"] for n in
                                ("receipt/allowed", "receipt/denied", "receipt/missing-authority"))
    assert (allowed["decision"], denied["reason_code"], refused["reason_code"]) == \
        ("allowed", "argument.pattern_matched", "tool.not_allowed")
    assert allowed["tool_name"] == denied["tool_name"] == refused["tool_name"]


@pytest.mark.skipif(WRITE, reason="generating")
def test_the_test_keys_come_from_their_published_seeds():
    """Anyone can make the same keys from the seeds and sign cases of their own."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    keys = V["test_keys"]["keys"]
    assert {k["label"].split("/")[0] for k in keys} == {"ed25519", "ml-dsa-65", "p-256"}
    for k in keys:
        kind, n = k["label"].split("/")
        seed = hashlib.sha256(f"{SEED_PREFIX}/{kind}/{n}".encode()).digest()
        assert k["seed"] == seed.hex(), k["label"]
        if kind == "ed25519":
            pub = Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
        elif kind == "ml-dsa-65":
            pub = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()
        else:
            scalar = int.from_bytes(seed, "big") % (P256_ORDER - 1) + 1
            assert k["private_scalar"] == f"{scalar:064x}"
            pub = ec.derive_private_key(scalar, ec.SECP256R1()).public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            assert k["fingerprint"] == tool.passkey_fingerprint(base64.b64encode(pub).decode())
        assert k["public_key"] == base64.b64encode(pub).decode(), k["label"]
    roles = {k["role"] for k in keys}
    assert {"audit key (Ed25519 half)", "passkey of admin 1", "egress proxy key"} <= roles
    assert "other" not in roles


@pytest.mark.skipif(WRITE, reason="generating")
def test_the_second_release_is_governed_by_the_first():
    two = CASES["authority/two-releases"]["document"]["releases"]
    first, second = two
    assert second["governed_by"]["number"] == 1
    assert second["governed_by"]["manifest_sha256"] == first["release"]["manifest"]["sha256"]
    assert second["bundle"]["previous"] == first["release"]["bundle"]["sha256"]
    added = set(second["manifest"]["signers"]) - set(first["manifest"]["signers"])
    assert added and all(second["manifest"]["signers"][u]["passkeys"] for u in added)
    # #2 was signed with a passkey #1 lists, not with the one it adds
    assert {str(s["user_id"]) for s in second["signatures"]} <= set(first["manifest"]["signers"])
    assert all(d["manifest"]["rp_id"] == "localhost" for d in two)


# ---------------------------------------------------------------------------
# Making them
# ---------------------------------------------------------------------------

class SeededKeys:
    """Key generation, made deterministic for the samples: Ed25519 keys (agents,
    the audit key, session keys, proxies), ML-DSA-65 keys and P-256 keys
    (passkeys) each come from a seed anyone can recompute, so others can sign
    cases of their own with the same keys:

        Ed25519:   the 32-byte seed is the private key (RFC 8032)
        ML-DSA-65: the 32-byte seed is the private key (FIPS 204 seed form)
        P-256:     the private scalar is int(seed) mod (n - 1) + 1
    """

    def __init__(self):
        self.n, self.made = Counter(), []

    def seed(self, kind):
        self.n[kind] += 1
        label = f"{kind}/{self.n[kind]}"
        return label, hashlib.sha256(f"{SEED_PREFIX}/{label}".encode()).digest()

    def install(self, monkeypatch):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec, mldsa
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        real_ec = ec.derive_private_key

        def ed25519():
            label, seed = self.seed("ed25519")
            key = Ed25519PrivateKey.from_private_bytes(seed)
            self.made.append({"label": label, "seed": seed.hex(),
                              "public_key": base64.b64encode(key.public_key().public_bytes_raw()).decode()})
            return key

        def ml_dsa():
            label, seed = self.seed("ml-dsa-65")
            key = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
            self.made.append({"label": label, "seed": seed.hex(),
                              "public_key": base64.b64encode(key.public_key().public_bytes_raw()).decode()})
            return key

        def p256(curve, backend=None):
            assert isinstance(curve, ec.SECP256R1), curve
            label, seed = self.seed("p-256")
            scalar = int.from_bytes(seed, "big") % (P256_ORDER - 1) + 1
            key = real_ec(scalar, curve)
            spki = key.public_key().public_bytes(serialization.Encoding.DER,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
            self.made.append({"label": label, "seed": seed.hex(), "private_scalar": f"{scalar:064x}",
                              "public_key": base64.b64encode(spki).decode(),
                              "fingerprint": tool.passkey_fingerprint(base64.b64encode(spki).decode())})
            return key

        monkeypatch.setattr(Ed25519PrivateKey, "generate", staticmethod(ed25519))
        monkeypatch.setattr(mldsa.MLDSA65PrivateKey, "generate", staticmethod(ml_dsa))
        monkeypatch.setattr(ec, "generate_private_key", p256)

    def published(self, roles):
        """The keys made, each with what it was used as (roles: public key -> role)."""
        return [{**k, "role": roles.get(k["public_key"], "other")} for k in self.made]


@pytest.fixture
def seeded_keys(monkeypatch):
    """Before the organization exists, so its audit key is seeded too."""
    keys = SeededKeys()
    keys.install(monkeypatch)
    return keys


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
async def test_generate(seeded_keys, client, admin_token, approver_token, db_session, org_and_users,
                        fake):  # noqa: F811
    from tests import signer
    from tests.test_egress_proxy import P, _check as _proxy_check, _px, _redeem, _setup, charge
    from tests.test_proxy_witness import _fields, _registered
    from tests.test_signed_approvals import _check as _pay_check, _gate, _record
    from tests.test_signed_approvals import _agent as _paying_agent
    from tests.test_policy_release import _second_admin
    from tests.test_proof_of_authority import _signed_header as _plain_header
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
    # two more agents of the MCP server: a clerk that may read files, but not under secrets/, and one with
    # no right to read files at all - three receipts side by side: allowed, denied, no authority
    clerk = await _mcp_agent(client, admin_token)
    stranger = await _mcp_agent(client, admin_token, tools=("db.read",))
    r = await client.post("/api/v1/agents/policies/", json={
        "name": "no secrets", "agent_id": clerk["id"], "priority": 100, "rules": {"argument_rules": [
            {"tool": "files.*", "arg": "path", "op": "not_matches", "value": "^secrets/", "effect": "deny"}]}},
        headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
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

    # -- 3. a delegated action, its chain bound to its first hop by the delegating agent
    r = await client.post(f"/api/v1/agents/{lead['id']}/delegate",
                          json=delegation_body(lead, helper["id"], "read the invoices table", ["read"],
                                               tools=["db.read"]), headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    b = await client.post(f"/api/v1/agents/{lead['id']}/delegation-chains/{r.json()['chain_id']}/bind",
                          json=chain_bind_body(lead, r.json()["chain_id"], r.json()["chain_root"]),
                          headers=auth_headers(admin_token))
    assert b.status_code == 200, b.text
    # another chain the same two agents started: its genuine first hop, to show in place of this one
    o = await client.post(f"/api/v1/agents/{lead['id']}/delegate",
                          json=delegation_body(lead, helper["id"], "drop the invoices table", ["read"],
                                               tools=["db.read"]), headers=auth_headers(admin_token))
    assert o.status_code == 200, o.text
    from app.models.delegation import DelegationHop
    other_hop = (await db_session.execute(select(DelegationHop).where(
        DelegationHop.chain_id == o.json()["chain_id"]))).scalar_one()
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

    # -- 5b. the same MCP server, three calls: within the rules, against a rule, outside the agent's rights
    async def _gateway_receipt(agent, args):
        r = await _call(client, agent, "tools/call", {"name": "files.read", "arguments": args})
        assert r.status_code == 200, r.text
        action = await _last(db_session, agent)
        await seals.seal_org(db_session, org_id)
        doc = (await client.get(f"/api/v1/pvp/receipts/{action.id}", headers=auth_headers(admin_token))).json()
        return doc
    allowed_rcpt = await _gateway_receipt(clerk, {"path": "reports/q3.txt"})
    denied_rcpt = await _gateway_receipt(clerk, {"path": "secrets/payroll.csv"})
    no_authority_rcpt = await _gateway_receipt(stranger, {"path": "reports/q3.txt"})
    assert [d["action"]["decision"] for d in (allowed_rcpt, denied_rcpt, no_authority_rcpt)] == \
        ["allowed", "denied", "denied"], (allowed_rcpt["action"], denied_rcpt["action"], no_authority_rcpt["action"])

    # -- 6. a second release: it adds an administrator's passkey, and is signed by the one release #1 lists
    admin2_token = await _second_admin(client, db_session, org_and_users)
    newcomer = await signer.signer(client, admin2_token)
    await _release(client, admin_token)
    args = {"path": "reports/november.txt"}
    r = await _call(client, worker, "tools/call", {"name": "files.read", "arguments": args},
                    headers={"X-Provenza-Action": _plain_header(worker, "files.read", args)})
    assert "result" in r.json(), r.text
    two = await _authority(client, admin_token, (await _last(db_session, worker)).id)
    assert [d["release"]["number"] for d in two["releases"]] == [1, 2]
    newcomer_uid = next(int(u) for u, p in two["releases"][-1]["manifest"]["signers"].items()
                        if p["role"] == "admin" and str(u) not in two["releases"][0]["manifest"]["signers"])

    # -- the trust anchors an outsider is given
    _, _, audit_fp = tool.check_receipt(full["receipt"], tool.Trust())
    _, signed = tool.check_release(full["releases"][-1])
    admin_fp = next(iter(signed.values()))
    approver_fp = tool.passkey_fingerprint(approved["receipt"]["approval"]["passkey"]["public_key"])
    agent_fp = tool.fingerprint(worker["public_key"], worker.get("pq_public_key"))
    proxy_fp = key_fingerprint(proxy_key.public)
    keys = {"audit": audit_fp, "administrator_passkey": admin_fp, "approver_passkey": approver_fp,
            "agent": agent_fp, "proxy": proxy_fp}
    cp = full["receipt"]["checkpoint"]
    roles = {cp["public_key"]: "audit key (Ed25519 half)", cp.get("pq_public_key"): "audit key (ML-DSA-65 half)",
             proxy_key.public: "egress proxy key"}
    for name, a in (("agent (MCP, task)", worker), ("agent (MCP, clerk)", clerk),
                    ("agent (MCP, no right to read files)", stranger), ("agent (payments)", payer),
                    ("agent (delegating)", lead),
                    ("agent (delegated)", helper), ("agent (calls through the egress proxy)", billing)):
        roles[a["public_key"]] = name
        if a.get("pq_public_key"):
            roles[a["pq_public_key"]] = name + " ML-DSA-65 half"
    for d in two["releases"]:
        for uid, person in d["manifest"]["signers"].items():
            for k in person["passkeys"].values():
                roles[k["public_key"]] = f"passkey of {person['role']} {uid}"
    for m in (full.get("mandate"), approved["receipt"].get("approval")):
        if m:
            roles[m["session_public_key"]] = f"session key of user {m['certificate']['statement']['user_id']}"
    roles[newcomer.public_key] = f"session key of user {newcomer_uid}"
    from app.models.agent_action import PermitSigningKey
    for k in (await db_session.execute(select(PermitSigningKey))).scalars():
        roles[k.public_key] = "permit signing key"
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
                  "listed in the signed manifest; which chain that first hop started, the delegating agent "
                  "signed itself (chain.bind)"),
        _case("receipt/proxy-witness", "receipt", {**trust, "proxy_fingerprint": [proxy_fp]}, witnessed,
              why="an egress proxy sent the call with the credential it holds; its own signed receipt names "
                  "exactly the recorded action (assurance: the executor's witness)"),
        _case("receipt/allowed", "receipt", dict(trust), allowed_rcpt,
              why="ALLOWED: an MCP call within the agent's rights and its argument rules, sent on by the "
                  "gateway; the decision, the reason and the policy that decided are in the sealed record"),
        _case("receipt/denied", "receipt", dict(trust), denied_rcpt,
              why="DENIED: the same agent, the same tool, an argument its rule forbids (a path under secrets/): "
                  "refused by the gateway and never sent on; the record names the rule that refused it"),
        _case("receipt/missing-authority", "receipt", dict(trust), no_authority_rcpt,
              why="MISSING AUTHORITY: an agent whose rights in the signed policy do not include the tool calls "
                  "it: refused by the gateway and never sent on; the record says no grant covers the call"),
        _case("completeness/agent-period", "completeness", {**trust, "require_full": True}, complete,
              why="every action of one agent over a period: chained seals, each in the signed audit log"),
        _case("authority/unsigned-call-has-gaps", "authority", dict(trust), unsigned,
              why="the agent did not sign this MCP call (no agent mode): verified, and the missing link is "
                  "reported as not proven"),
        _case("authority/proxy-witness", "authority", {**trust, "passkey": [admin_fp]}, witnessed_authority,
              why="the call the egress proxy sent: its receipt is signed with the proxy key the signed manifest "
                  "lists"),
        _case("authority/two-releases", "authority", {**trust, "passkey": [admin_fp], "require_full": True}, two,
              why="the history has two releases: #2 adds a second administrator's passkey and is signed by the "
                  "passkey release #1 lists - the release before governs who may sign; bundle.previous of #2 is "
                  "#1's bundle hash"),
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
    def signed_by_newcomer(doc):
        """Release #2 signed only with the passkey that #2 itself adds."""
        d = doc["releases"][-1]
        st = dict(d["signatures"][0]["statement"], user_id=newcomer_uid)
        d["signatures"] = [{"user_id": newcomer_uid, "credential_id": newcomer.device.id, "statement": st,
                            "assertion": newcomer.device.get(forgery.b64url(hashlib.sha256(
                                forgery.canonical(st)).digest()))}]

    bad("authority/release-signed-by-a-passkey-it-adds", two, signed_by_newcomer,
        "release #2 signed only with the passkey #2 itself adds: the manifest of release #1 governs who may sign "
        "#2, and lists no such passkey - a new passkey counts from the release after the one that adds it")
    bad("authority/release-history-without-the-first", two, lambda d: d["releases"].pop(0),
        "release #2 without #1: the history must start at the organization's first release")
    bad("authority/release-governed-by-itself", two, lambda d: d["releases"][-1].update(
        governed_by=dict(d["releases"][-1]["governed_by"], manifest=d["releases"][-1]["manifest"],
                         manifest_sha256=d["releases"][-1]["release"]["manifest"]["sha256"])),
        "release #2 claims its own manifest as the one that governs it")
    bad("authority/release-signed-for-another-site", forgery.resign_first_release(full, rp_id="other.example"),
        lambda d: None, "the first release made again with a passkey used on another relying party than the one "
        "the manifest names: its rpIdHash does not match", args={**trust})

    def approval_for_another_site(doc):
        ap = doc["receipt"]["approval"]
        cert = ap["certificate"]
        cert["assertion"] = approver_device.get(forgery.b64url(hashlib.sha256(
            forgery.canonical(cert["statement"])).digest()), rp_id="other.example")

    approver_device = signer._signers[approver_token].device
    bad("authority/approval-made-for-another-site", approved, approval_for_another_site,
        "the approver's genuine passkey certified the session on another relying party than the manifest names")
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
    def hop_unsigned(doc):
        doc["delegation"]["hops"][-1].update(signed_by=None, signed_payload=None)
        doc["delegation"].pop("bind", None)   # nothing signed is left to bind

    bad("authority/delegation-hop-unsigned", delegated, hop_unsigned,
        "the hop's signature was taken off: with --require-full a failure, as the signed manifest lists a key for "
        "the delegating agent", args={**trust, "require_full": True})
    bad("authority/delegation-hop-other-chain", delegated, put(["delegation", "hops", -1, "chain_id"], 99),
        "a hop shown in the action's chain that belongs to another chain")

    def another_first_hop(doc):
        hop = doc["delegation"]["hops"][0]
        hop["signed_payload"] = other_hop.signed_payload
        hop["signed_by"] = dict(hop["signed_by"], signature=other_hop.signature,
                                pq_signature=other_hop.pq_signature)
        doc["delegation"].pop("root_sha256", None)

    bad("authority/delegation-first-hop-of-another-chain", delegated, another_first_hop,
        "the genuine first hop of another chain the same two agents started, shown as this chain's: the "
        "delegating agent bound this chain to another first hop (chain.bind)")
    bad("authority/delegation-chain-unbound", delegated, put(["delegation", "bind"], DELETE),
        "the chain.bind statement taken off: which chain the first hop started then rests on the server's word - "
        "with --require-full a failure", args={**trust, "require_full": True})
    bad("authority/delegation-bind-other-chain", delegated,
        put(["delegation", "bind", "statement", "chain_id"], lambda v: v + 1),
        "the chain.bind statement names another chain than the one the action is in")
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

    for c in cases:     # the passkeys forgeries were made with
        for d in c["document"].get("releases") or []:
            for person in d["manifest"]["signers"].values():
                for k in person["passkeys"].values():
                    roles.setdefault(k["public_key"], f"a forger's passkey ({c['name']})")
    for c in cases:
        if c["expect"] == "verified":
            got, out = runner.run_case(c, tool=runner._tool())
            assert got == "verified", (c["name"], out)

    vectors = {
        "comment": "made by this server with test keys (backend/tests/test_authority_vectors.py, "
                   "PROVENZA_WRITE_AUTHORITY_VECTORS=1); checked by the same test; run with "
                   "tools/audit_vectors.py sdk/testdata/authority-vectors.json. keys: the trust anchors an "
                   "outsider is given (docs/proof-of-authority.md#check-it). test_keys: every key the samples "
                   "were made with, from published seeds - TEST KEYS, never for anything real",
        "format": FORMAT,
        "keys": keys,
        "test_keys": {"seed": f"SHA-256(\"{SEED_PREFIX}/\" + kind + \"/\" + n), the n-th key of its kind",
                      "ed25519": "the seed is the private key (RFC 8032)",
                      "ml-dsa-65": "the seed is the private key (FIPS 204 seed form)",
                      "p-256": "private scalar = int(seed, big-endian) mod (n - 1) + 1; public_key is DER SPKI",
                      "keys": seeded_keys.published(roles)},
        "cases": cases,
    }
    VECTORS.write_text(json.dumps(vectors, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    SAMPLES.mkdir(exist_ok=True)
    by_name = {c["name"]: c for c in cases}
    for name, file in SAMPLE_FILES.items():
        (SAMPLES / file).write_text(json.dumps(by_name[name]["document"], indent=1, ensure_ascii=False) + "\n",
                                    encoding="utf-8")


@pytest.mark.skipif(not WRITE, reason="set PROVENZA_WRITE_AUTHORITY_VECTORS=1 to make the samples again")
@pytest.mark.asyncio
async def test_generate_added(seeded_keys, client, admin_token, db_session, org_and_users):
    """Who let the agent in, signed (docs/proof-of-authority.md#who-added-the-agent).
    Made on their own and added to the file, so the samples before them stay as
    published. The keys are the same published seeds."""
    from tests.enrollment_helpers import rotate
    from tests.test_agent_signatures import _joined, _sign_owner
    from app.services import audit_signer

    # the audit key of the samples before, and otherwise keys of their own
    before = [k for k in _load()["test_keys"]["keys"] if k.get("sample") != "added"]
    label = {k["role"]: int(k["label"].split("/")[1]) for k in before}
    seeded_keys.n.update({"ed25519": label["audit key (Ed25519 half)"] - 1,
                          "ml-dsa-65": label["audit key (ML-DSA-65 half)"] - 1})
    db_session.add(audit_signer.create(org_and_users["org"].id))
    await db_session.commit()
    seeded_keys.made.clear()
    seeded_keys.n.update({kind: max(int(k["label"].split("/")[1]) for k in before if k["label"].startswith(kind + "/"))
                          - seeded_keys.n[kind] for kind in ("ed25519", "ml-dsa-65", "p-256")})

    agent, _ = await _joined(client, admin_token)
    other, _ = await _joined(client, admin_token)
    r, new = await rotate(client, agent)
    assert r.status_code == 200, r.text
    roles = {agent["public_key"]: "agent (added, signed), its first key", other["public_key"]: "agent (another one)",
             new["public_key"]: "agent (added, signed), its key since the rotation"}
    agent.update(new)
    assert (await _sign_owner(client, admin_token, agent["id"])).status_code == 200
    await _release(client, admin_token)
    full = await _authority(client, admin_token, await _act(client, admin_token, agent))
    theirs = (await _authority(client, admin_token, await _act(client, admin_token, other)))["sponsor"]
    _, _, audit_fp = tool.check_receipt(full["receipt"], tool.Trust())
    _, signed = tool.check_release(full["releases"][-1])
    trust = {"fingerprint": [audit_fp]}
    cases = [_case("authority/added-signed", "authority",
                   {**trust, "passkey": sorted(signed.values()), "require_full": True}, full,
                   why="who let the agent in: an administrator signed the enrollment with their passkey, the "
                       "agent's own key signed the same enrollment, the key was rotated once since (signed by the "
                       "old key and the new one), and its owner signed for the agent and the key it has now")]

    def bad(name, change, why):
        doc = copy.deepcopy(full)
        change(doc["sponsor"])
        c = _case(name, "authority", dict(trust), doc, "not_verified", why=why)
        c["reason"] = _reason(c)
        cases.append(c)

    bad("authority/added-rights-changed", lambda s: s["enrollment"]["statement"].update(allowed_tools=["db.drop"]),
        "the rights in the enrollment differ from what the person signed")
    bad("authority/added-another-agents-enrollment", lambda s: s.update(theirs),
        "the genuine enrollment of another agent: it leads to that agent's key, not to the one that signed the action")
    bad("authority/added-another-enrollment-signed", lambda s: s.update(enrollment=theirs["enrollment"]),
        "the person signed another enrollment than the one the agent's key signed")
    bad("authority/added-rotation-left-out", lambda s: s["keys"].pop(),
        "a key rotation left out: the enrolled key is not the one that signed the action")
    bad("authority/owner-signed-for-another-agent", lambda s: s["owner"]["statement"].update(agent_id=other["id"]),
        "the owner's statement names another agent")

    for uid, person in full["releases"][-1]["manifest"]["signers"].items():
        for k in person["passkeys"].values():
            roles[k["public_key"]] = f"passkey of {person['role']} {uid} (agent added)"
    roles[full["sponsor"]["enrollment"]["session_public_key"]] = "session key of the administrator (agent added)"
    from app.models.agent_action import PermitSigningKey
    for k in (await db_session.execute(select(PermitSigningKey))).scalars():
        roles[k.public_key] = "permit signing key (agent added)"

    vectors = _load()
    vectors["test_keys"]["keys"] = before + [{**k, "sample": "added"} for k in seeded_keys.published(roles)]
    assert vectors["keys"]["audit"] == audit_fp, "the same audit key as the other samples"
    vectors["cases"] = [c for c in vectors["cases"] if c["name"] not in {x["name"] for x in cases}] + cases
    VECTORS.write_text(json.dumps(vectors, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    (SAMPLES / SAMPLE_FILES["authority/added-signed"]).write_text(
        json.dumps(full, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
