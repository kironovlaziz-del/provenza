# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The SDKs bind a chain to its first hop against THIS server (chain.bind,
docs/agent-signing.md): the chain_root the server names is the hash the SDK
computed from what it signed, and the statement the SDK signs is accepted -
Ed25519 and hybrid keys, Python and JS (Go: tests/test_sdk_go.py). The JS
SDK talks to the server through a bridge: each request it makes is written to stdout, sent here to
the app, and the answer written back on stdin.
"""

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from httpx import ASGITransport

from app.main import app
from app.models.delegation import DelegationChain
from tests.delegation_helpers import chain_bind_body, delegation_body
from tests.enrollment_helpers import enroll

ROOT = Path(__file__).resolve().parents[2]
JS = ROOT / "sdk" / "js"
sys.path.insert(0, str(ROOT / "sdk" / "python" / "src"))

from provenza import identity as ids  # noqa: E402
from provenza.agent import Agent  # noqa: E402
from provenza.crypto import Keys  # noqa: E402


async def pair(client, admin_token, tmp_path, name, hybrid):
    lead = await enroll(client, admin_token, name=f"{name}-lead", capabilities=("read",), hybrid=hybrid)
    helper = await enroll(client, admin_token, name=f"{name}-helper", capabilities=("read",))
    identity = tmp_path / f"{name}.json"
    ids.save(ids.Identity(keys=Keys(lead["private_key"], lead["public_key"], lead.get("pq_private_key"),
                                    lead.get("pq_public_key")),
                          server="http://test", agent_id=lead["id"], api_key=lead["api_key"], name=name), identity)
    return lead, helper, identity


async def bound(db_session, chain_id, lead):
    chain = await db_session.get(DelegationChain, chain_id)
    await db_session.refresh(chain)
    assert chain.bound_at is not None and chain.bind_statement["agent_id"] == lead["id"]
    assert chain.bind_statement["chain_root"] == chain.root_sha256
    assert (chain.bind_pq_signature is not None) == bool(lead.get("pq_public_key"))
    return chain


async def bridged(client, argv):
    """Run an SDK program whose HTTP goes out on stdout as JSON lines; send
    each request to this app and write the answer back on stdin. Returns the
    (path, status) of each request and what the program printed as done."""
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    paths, out = [], None
    try:
        for _ in range(5):
            line = proc.stdout.readline()
            assert line, proc.stderr.read()
            msg = json.loads(line)
            if "done" in msg:
                out = msg["done"]
                break
            headers = {k: v for k, v in msg["headers"].items() if k.lower() not in ("host", "content-length")}
            r = await client.request(msg["method"], msg["url"], content=msg["body"] or None, headers=headers)
            paths.append((msg["url"].split("/api/v1")[-1], r.status_code))
            proc.stdin.write(json.dumps({"status": r.status_code, "body": r.text}) + "\n")
            proc.stdin.flush()
    finally:
        proc.kill()
        proc.wait(timeout=10)
    return paths, out


def assert_bound_by_the_sdk(paths, out, lead):
    assert out is not None and out["bound"] is True, (paths, out)
    assert [p for p, _ in paths] == [f"/agents/{lead['id']}/delegate",
                                    f"/agents/{lead['id']}/delegation-chains/{out['chain_id']}/bind"]
    assert all(s == 200 for _, s in paths), paths


@pytest.mark.asyncio
@pytest.mark.parametrize("hybrid", [False, True], ids=["ed25519", "hybrid"])
async def test_the_python_sdk_binds_its_chain(client, admin_token, db_session, tmp_path, hybrid):
    lead, helper, identity = await pair(client, admin_token, tmp_path, "py-bind", hybrid)
    agent = Agent("py-bind", server_url="http://test", identity_path=str(identity),
                  async_transport=ASGITransport(app=app))
    out = await agent.adelegate(helper["id"], "summarize", ["read"])
    assert out["bound"] is True, out
    await bound(db_session, out["chain_id"], lead)

    # a hop in that chain starts nothing: no second bind
    more = await agent.adelegate(helper["id"], "again", ["read"], chain_id=out["chain_id"])
    assert more["chain_id"] == out["chain_id"] and not more.get("bound")


BRIDGE = r"""
import { Agent } from "%(dist)s/index.js";
import { createInterface } from "node:readline";
const cfg = JSON.parse(process.argv[1]);
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const fetch = async (url, init) => {
  const headers = Object.fromEntries(new Headers(init.headers ?? {}).entries());
  process.stdout.write(JSON.stringify({ method: init.method ?? "GET", url, headers, body: init.body ?? null }) + "\n");
  const { value } = await lines.next();
  const r = JSON.parse(value);
  return new Response(r.body, { status: r.status, headers: { "content-type": "application/json" } });
};
const agent = await Agent.create({ serverUrl: cfg.server, identityPath: cfg.identity, fetch });
const out = await agent.delegate(cfg.to, "summarize", ["read"]);
process.stdout.write(JSON.stringify({ done: out }) + "\n");
"""


@pytest.mark.skipif(shutil.which("node") is None or not (JS / "dist" / "index.js").exists(),
                    reason="needs node and a built sdk/js (npm ci && npm run build)")
@pytest.mark.asyncio
@pytest.mark.parametrize("hybrid", [False, True], ids=["ed25519", "hybrid"])
async def test_the_js_sdk_binds_its_chain(client, admin_token, db_session, tmp_path, hybrid):
    lead, helper, identity = await pair(client, admin_token, tmp_path, "js-bind", hybrid)
    paths, out = await bridged(client, ["node", "--input-type=module", "-e",
                                         BRIDGE % {"dist": (JS / "dist").as_posix()},
                                         json.dumps({"server": "http://test", "identity": str(identity),
                                                     "to": helper["id"]})])
    assert_bound_by_the_sdk(paths, out, lead)
    await bound(db_session, out["chain_id"], lead)



@pytest.mark.asyncio
async def test_an_agent_key_binds_only_its_own_chains(client, admin_token):
    lead = await enroll(client, admin_token, name="key-bind-lead", capabilities=("read",))
    helper = await enroll(client, admin_token, name="key-bind-helper", capabilities=("read",))
    r = await client.post(f"/api/v1/agents/{lead['id']}/delegate",
                          json=delegation_body(lead, helper["id"], "summarize", ["read"]),
                          headers={"X-Agent-Key": lead["api_key"]})
    assert r.status_code == 200, r.text
    chain_id, root = r.json()["chain_id"], r.json()["chain_root"]
    url = f"/api/v1/agents/{lead['id']}/delegation-chains/{chain_id}/bind"
    body = chain_bind_body(lead, chain_id, root)
    # another agent's key, in the lead's name: impersonation
    r = await client.post(url, json=body, headers={"X-Agent-Key": helper["api_key"]})
    assert r.status_code == 403, r.text
    r = await client.post(url, json=body, headers={"X-Agent-Key": lead["api_key"]})
    assert r.status_code == 200, r.text
