# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The offline verifier (tools/verifier, one HTML page) gives the same verdict
as tools/provenza_audit.py - two implementations of the same rules, written
separately. Every evidence file here, and many altered copies of each, are
read by both: each must say VERIFIED (or VERIFIED, WITH GAPS) exactly where
the other does.
"""

import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import random
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VER = ROOT / "tools" / "verifier"
SAMPLES = ROOT / "sdk" / "testdata" / "authority"
VECTORS = ROOT / "sdk" / "testdata" / "audit-vectors.json"
_spec = importlib.util.spec_from_file_location("provenza_audit_tool_offline", ROOT / "tools" / "provenza_audit.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

pytestmark = pytest.mark.skipif(shutil.which("node") is None or not (VER / "node_modules" / "@noble").exists(),
                                reason="needs node and tools/verifier's dependencies (npm ci)")

# the Python command for each kind, and how each option is spelled there
COMMAND = {"receipt": "receipt", "authority": "authority", "completeness": "completeness", "release": "release",
           "audit_proof": "verify", "checkpoint": "checkpoint", "consistency": "consistency", "stop": "stop",
           "stop_check": "stop-check", "incident": "incident", "revocations": "revocations", "trace": "trace", "report": "report"}
REQUIRE = {"stop": "--require-all", "stop_check": "--require-all", "authority": "--require-full",
           "completeness": "--require-full", "incident": "--require-full", "revocations": "--require-full",
           "checkpoint": "--require-rekor", "consistency": "--require-rekor"}


def _argv(kind, path, opts):
    argv = [COMMAND[kind], str(path)]
    if kind != "release":
        for fp in opts.get("fingerprints") or []:
            argv += ["--fingerprint", fp]
    if kind in ("receipt", "release", "authority", "incident", "stop", "stop_check"):
        for fp in opts.get("passkeys") or []:
            argv += ["--approver-passkey" if kind == "receipt" else "--passkey", fp]
    if opts.get("agentFingerprint") and kind in ("receipt", "authority", "incident"):
        argv += ["--agent-fingerprint", opts["agentFingerprint"]]
    if opts.get("nonce") and kind == "stop_check":
        argv += [f"--nonce={opts['nonce']}"]   # a nonce may start with "-"
    if kind in ("checkpoint", "consistency"):
        for fp in opts.get("publishingKeys") or []:
            argv += ["--publishing-key", fp]
        for i, pem in enumerate(opts.get("rekorKeys") or []):
            key = path.with_suffix(f".rekor{i}.pem")
            key.write_text(pem)
            argv += ["--rekor-key", str(key)]
        if opts.get("pinned") and kind == "consistency":
            pinned = path.with_suffix(".pinned.json")
            pinned.write_text(opts["pinned"])
            argv += ["--pinned", str(pinned)]
    if opts.get("requireAll") and kind in REQUIRE:
        argv += [REQUIRE[kind]]
    return argv


def _py(kind, path, opts):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            code = tool.main(_argv(kind, path, opts))
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
        except Exception:  # noqa: BLE001 - a crash on a malformed file is "not verified" too
            code = 1
    text = out.getvalue()
    return code == 0, "not proven:" in text


def _js(requests):
    lines = "".join(json.dumps(r) + "\n" for r in requests)
    p = subprocess.run(["node", "test/cli.mjs"], cwd=VER, input=lines, capture_output=True, text=True, timeout=600)
    assert p.returncode == 0, p.stderr
    return [json.loads(x) for x in p.stdout.splitlines()]


def _ok(r):
    return r["status"] in ("verified", "gaps")


def _leaves(v, path=()):
    if isinstance(v, dict):
        for k, x in v.items():
            yield from _leaves(x, path + (k,))
        if v:
            yield path                                   # the object itself: a key to drop
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _leaves(x, path + (i,))
    else:
        yield path


def _at(doc, path):
    for p in path[:-1]:
        doc = doc[p]
    return doc


ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def _mutate(doc, rnd):
    """One small change somewhere in the document."""
    doc = copy.deepcopy(doc)
    paths = [p for p in _leaves(doc) if p]
    path = rnd.choice(paths)
    parent, key = _at(doc, path), path[-1]
    v = parent[key]
    if isinstance(v, dict):
        if not v:
            return doc, f"{path}: empty object"
        k = rnd.choice(list(v))
        del v[k]
        return doc, f"{path}: dropped {k}"
    if isinstance(v, bool):
        parent[key] = not v
    elif isinstance(v, int):
        parent[key] = v + rnd.choice((1, -1))
    elif isinstance(v, float):
        parent[key] = v + 1.5
    elif isinstance(v, str) and v:
        i = rnd.randrange(len(v))
        alphabet = ALNUM if v[i] in ALNUM else ALNUM + "{}[]:,\""
        parent[key] = v[:i] + rnd.choice([c for c in alphabet if c != v[i]]) + v[i + 1:]
    elif v is None:
        parent[key] = 0
    else:
        parent[key] = None
    return doc, f"{path}: {str(v)[:40]!r} changed"


def _cross(tmp_path, cases, mutants=30, seed=7):
    """cases: (name, kind, doc, options). Each, and `mutants` altered copies,
    through both verifiers."""
    rnd = random.Random(seed)
    runs = []
    for name, kind, doc, opts in cases:
        variants = [(name, doc)] + [(f"{name} / {d}", m) for m, d in
                                    (_mutate(doc, rnd) for _ in range(mutants))]
        for label, d in variants:
            path = tmp_path / f"doc{len(runs)}.json"
            path.write_text(json.dumps(d))
            runs.append((label, kind, path, opts))
    results = _js([{"file": str(p), "options": o} for _, _, p, o in runs])
    differ = []
    verified = 0
    for (label, kind, path, opts), r in zip(runs, results):
        py_ok, py_gaps = _py(kind, path, opts)
        js_ok = _ok(r)
        if r["kind"] not in (kind, None) or py_ok != js_ok or (py_ok and py_gaps != bool(r["gaps"])
                                                             and kind in ("authority", "completeness")):
            differ.append(f"{label}: python {'VERIFIED' if py_ok else 'NOT'}{' with gaps' if py_gaps else ''}, "
                          f"page {r['status']} ({r['headline'][:160]})")
        verified += py_ok
    assert not differ, "\n".join(differ[:20])
    return len(runs), verified


# ---------------------------------------------------------------------------- the published samples

def test_the_published_samples_and_altered_copies(tmp_path):
    cases = []
    for f in sorted(SAMPLES.glob("*.json")):
        doc = json.loads(f.read_text())
        kind = {"receipt": "receipt", "authority": "authority", "completeness": "completeness"}[doc["type"]]
        cases.append((f.name, kind, doc, {}))
    n, ok = _cross(tmp_path, cases, mutants=40)
    assert ok >= len(cases), "every sample verifies as published"
    assert n > 300


def test_pins_given_or_wrong(tmp_path):
    receipt = json.loads((SAMPLES / "receipt-allowed.json").read_text())
    approved = json.loads((SAMPLES / "proof-of-authority-approved.json").read_text())
    audit_fp = receipt["audit_proof"]["checkpoint"]["key_fingerprint"]
    passkeys = sorted({p["fingerprint"] for d in approved["releases"] for s in d["manifest"]["signers"].values()
                       for p in (s.get("passkeys") or {}).values()})
    cases = [
        ("receipt, audit key pinned", "receipt", receipt, {"fingerprints": [audit_fp]}),
        ("receipt, another audit key", "receipt", receipt, {"fingerprints": ["SHA256:" + "A" * 43]}),
        ("authority, passkeys pinned", "authority", approved, {"fingerprints": [audit_fp], "passkeys": passkeys}),
        ("authority, unknown passkey", "authority", approved, {"passkeys": ["SHA256:" + "B" * 43]}),
        ("authority, wrong agent key", "authority", approved, {"agentFingerprint": "SHA256:" + "C" * 43}),
        ("authority, require full", "authority", approved, {"requireAll": True}),
        ("receipt, audit key without SHA256:", "receipt", receipt, {"fingerprints": [audit_fp[7:]]}),
        ("authority, keys in lower case, no prefix", "authority", approved,
         {"fingerprints": ["sha256:" + audit_fp[7:]], "passkeys": [p[7:] for p in passkeys]}),
    ]
    _cross(tmp_path, cases, mutants=0)


def test_a_fingerprint_without_its_prefix_is_the_same_key(tmp_path):
    receipt = json.loads((SAMPLES / "receipt-allowed.json").read_text())
    fp = receipt["audit_proof"]["checkpoint"]["key_fingerprint"]
    path = tmp_path / "r.json"
    path.write_text(json.dumps(receipt))
    for given in (fp, fp[7:], "sha256:" + fp[7:], fp[7:] + "="):
        assert _py("receipt", path, {"fingerprints": [given]}) == (True, False), given
    assert _py("receipt", path, {"fingerprints": ["A" * 43]})[0] is False
    assert tool.norm_fingerprint(" " + fp[7:] + " ") == fp
    assert tool.norm_fingerprint("not a fingerprint") == "not a fingerprint"


# ---------------------------------------------------------------------------- the audit vectors

def _vector_options(a):
    o = {"fingerprints": a.get("fingerprint") or [], "publishingKeys": a.get("publishing_key") or [],
         "requireAll": bool(a.get("require_rekor"))}
    if a.get("rekor_key"):
        o["rekorKeys"] = [a["rekor_key"]]
    if a.get("pinned"):
        o["pinned"] = json.dumps(a["pinned"])
    return o


KIND = {"verify": "audit_proof", "checkpoint": "checkpoint", "consistency": "consistency"}


def test_the_audit_vectors(tmp_path):
    """sdk/testdata/audit-vectors.json, as the page reads them: the expected
    verdict of every proof, checkpoint, consistency, key-rotation and Rekor
    case (a real Sigstore entry among them). RFC 3161 time-stamps are left to
    the command line, which needs the authority's certificate."""
    vec = json.loads(VECTORS.read_text())
    runs = []
    for c in vec["cases"]:
        if "tsa_ca" in c["args"]:
            continue
        path = tmp_path / (c["name"].replace("/", "_") + ".json")
        path.write_text(json.dumps(c["document"]))
        runs.append((c, path, _vector_options(c["args"])))
    results = _js([{"file": str(p), "options": o} for _, p, o in runs])
    wrong = [f"{c['name']}: expected {c['expect']}, page {r['status']} ({r['headline'][:160]})"
             for (c, _, _), r in zip(runs, results) if _ok(r) != (c["expect"] == "verified")]
    assert not wrong, "\n".join(wrong)
    assert len(runs) >= 38


def test_rekor_and_pinned_vectors_altered(tmp_path):
    vec = {c["name"]: c for c in json.loads(VECTORS.read_text())["cases"]}
    cases = []
    for name in ("rekor/valid", "sigstore/valid", "consistency/valid-pinned", "rotation/valid", "consistency/valid"):
        c = vec[name]
        cases.append((name, KIND[c["command"]], c["document"], _vector_options(c["args"])))
        if c["args"].get("require_rekor"):
            o = dict(_vector_options(c["args"]), requireAll=False, publishingKeys=[])
            cases.append((name + " (Rekor not required)", KIND[c["command"]], c["document"], o))
    n, ok = _cross(tmp_path, cases, mutants=60, seed=5)
    assert ok >= len(cases) and n > 400


# ---------------------------------------------------------------------------- stops, releases (made here)

async def test_stops_and_releases(client, admin_token, db_session, tmp_path):
    from sqlalchemy import update

    from app.models.egress_proxy import EgressProxy
    from app.models.egress_sensor import EgressSensor
    from app.pvp import signed_policy
    from app.services import audit_proofs
    from tests import signer
    from tests.conftest import auth_headers
    from tests.test_policy_release import _prepare, _sign
    from tests.test_stop_receipt import K, P, Asked, Key, _agent, _nonce, _proxy, _stop

    signed_policy.forget()
    await db_session.execute(update(EgressProxy).values(enabled=False))
    await db_session.execute(update(EgressSensor).values(enabled=False))
    await db_session.commit()
    h = auth_headers(admin_token)
    pk = Key()
    proxy, preg = await _proxy(client, admin_token, pk)
    await signer.signer(client, admin_token)
    draft = await _prepare(client, admin_token)
    assert (await _sign(client, admin_token, draft["id"])).status_code == 200
    release = (await client.get(f"/api/v1/policy-releases/{draft['id']}", headers=h)).json()
    agent = await _agent(client, admin_token)
    stop = await _stop(client, admin_token, "agent", agent["id"])
    r = await client.post(f"{P}/stop-acks", json=pk.ack(preg["org_id"], stop["id"], "egress_proxy", preg["proxy_id"],
                                                        {"refuses": "agents", "agents": [agent["id"]]}), headers=proxy)
    assert r.json()["status"] == "acknowledged"
    nonce = _nonce()
    check = (await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": nonce}, headers=h)).json()
    me = Asked(pk, preg["org_id"], stop["id"], "egress_proxy", preg["proxy_id"])
    assert (await client.post(f"{P}/stop-attestations", json=me.answer(check["id"], nonce), headers=proxy)).status_code == 200
    await audit_proofs.checkpoint(db_session, preg["org_id"])
    stop_doc = (await client.get(f"{K}/events/{stop['id']}/proof", headers=h)).json()
    check_doc = (await client.get(f"{K}/events/{stop['id']}/checks/{check['id']}/proof", headers=h)).json()
    audit_fp = stop_doc["record"]["checkpoint"]["key_fingerprint"]
    signed_policy.forget()

    cases = [
        ("release", "release", release, {}),
        ("stop receipt", "stop", stop_doc, {"fingerprints": [audit_fp]}),
        ("stop receipt, require all", "stop", stop_doc, {"requireAll": True}),
        ("stop check, my nonce", "stop_check", check_doc, {"nonce": nonce}),
        ("stop check, another nonce", "stop_check", check_doc, {"nonce": _nonce()}),
        ("stop check, no nonce", "stop_check", check_doc, {}),
        ("stop check, unsealed", "stop_check", dict(check_doc, record=None), {"nonce": nonce}),
    ]
    n, ok = _cross(tmp_path, cases, mutants=40, seed=11)
    assert ok >= 5 and n > 250


# ---------------------------------------------------------------------------- compliance reports (made here)

async def test_compliance_reports(client, admin_token, tmp_path):
    from tests.conftest import auth_headers

    h = auth_headers(admin_token)
    # a name JSON writes differently in Python and JavaScript when escaped
    r = await client.post("/api/v1/inventory/", json={"name": "Yordamchi – o‘zbekcha 🤖 \u2028", "kind": "other",
                                                      "domain": "general"}, headers=h)
    assert r.status_code == 200, r.text
    C = "/api/v1/compliance/reports"
    docs = []
    for _ in range(2):
        rid = (await client.post(C, json={"frameworks": ["eu_ai_act", "iso42001"]}, headers=h)).json()["id"]
        r = await client.get(f"{C}/{rid}/file", headers=h)
        assert r.status_code == 200, r.text
        docs.append(r.json())
    doc, other = docs
    fp = doc["audit_proof"]["checkpoint"]["key_fingerprint"]
    cases = [
        ("report", "report", doc, {}),
        ("report, audit key pinned", "report", doc, {"fingerprints": [fp]}),
        ("report, another audit key", "report", doc, {"fingerprints": ["SHA256:" + "A" * 43]}),
        ("another report's proof", "report", dict(doc, audit_proof=other["audit_proof"]), {}),
        ("another report's number", "report", dict(doc, report_id=other["report_id"]), {}),
        ("no proof", "report", dict(doc, audit_proof=None), {}),
        ("content of another", "report", dict(doc, content=other["content"]), {}),
        ("content left out", "report", {k: v for k, v in doc.items() if k != "content"}, {}),
    ]
    n, ok = _cross(tmp_path, cases, mutants=60, seed=17)
    assert ok >= 2 and n > 400
    path = tmp_path / "plain.json"
    for name, _, d, o in cases:
        path.write_text(json.dumps(d))
        assert _py("report", path, o)[0] is (name in ("report", "report, audit key pinned")), name
    # rewriting the text with its hash does not help: the audit log holds the old one
    forged = json.loads(doc["canonical"])
    forged["summary"]["eu_ai_act"]["score"] = 100
    text = json.dumps(forged, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    bad = dict(doc, content=forged, canonical=text, sha256=hashlib.sha256(text.encode()).hexdigest())
    path.write_text(json.dumps(bad))
    assert _py("report", path, {})[0] is False
    assert _js([{"file": str(path), "options": {}}])[0]["status"] == "failed"


# ---------------------------------------------------------------------------- incidents, revocations, TRACE (made here)

async def test_incident_bundles(client, admin_token, db_session, tmp_path):
    from app.services import audit_proofs
    from tests.conftest import auth_headers
    from tests.test_incident_bundle import _bundle, _story
    from tests.test_stop_receipt import K, P, Asked, _nonce, _only_proxy, _stop

    agent, incident_id = await _story(client, admin_token, db_session)
    plain = await _bundle(client, admin_token, incident_id)
    pk, proxy, preg = await _only_proxy(client, admin_token, db_session)
    stop = await _stop(client, admin_token, "agent", agent["id"])
    await client.post(f"{P}/stop-acks", json=pk.ack(preg["org_id"], stop["id"], "egress_proxy", preg["proxy_id"],
                                                    {"refuses": "agents", "agents": [agent["id"]]}), headers=proxy)
    nonce = _nonce()
    check = (await client.post(f"{K}/events/{stop['id']}/checks", json={"nonce": nonce},
                               headers=auth_headers(admin_token))).json()
    me = Asked(pk, preg["org_id"], stop["id"], "egress_proxy", preg["proxy_id"])
    await client.post(f"{P}/stop-attestations", json=me.answer(check["id"], nonce), headers=proxy)
    await audit_proofs.checkpoint(db_session, preg["org_id"])
    with_stops = await _bundle(client, admin_token, incident_id)
    assert any(s["receipt"] for s in with_stops["stops"])

    unsigned = copy.deepcopy(plain)               # what rests on the server's word
    for c in unsigned["checks"]:
        c["requested"] = None
    unsigned["audit"] = [p for p in unsigned["audit"] if p["record"]["payload"]["action"] != "quarantined"]
    afp = plain["agent"]["key_fingerprint"]
    cases = [
        ("incident", "incident", plain, {"agentFingerprint": afp}),
        ("incident, require full", "incident", plain, {"requireAll": True}),
        ("incident, another agent key", "incident", plain, {"agentFingerprint": "SHA256:" + "D" * 43}),
        ("incident with stops", "incident", with_stops, {}),
        ("incident with stops, require full", "incident", with_stops, {"requireAll": True}),
        ("incident, unsigned checks", "incident", unsigned, {}),
        ("incident, unsigned checks, require full", "incident", unsigned, {"requireAll": True}),
    ]
    n, ok = _cross(tmp_path, cases, mutants=50, seed=13)
    assert ok >= 4 and n > 300


async def test_revocation_lists(client, admin_token, db_session, tmp_path):
    from app.services import audit_proofs
    from tests.conftest import auth_headers
    from tests.test_kill_switch import _agent, _stop
    from tests.test_manifest_revocation import M, _manifest

    agents = [await _agent(client, admin_token) for _ in range(3)]
    for a in agents:
        await _manifest(client, admin_token, a["id"])
        await _stop(client, admin_token, "agent", a["id"])
    from app.models.agent import Agent
    org_id = (await db_session.get(Agent, agents[0]["id"])).org_id
    await audit_proofs.checkpoint(db_session, org_id)
    inv = (await client.get(f"{M}/revocations", headers=auth_headers(admin_token))).json()
    assert len(inv["revocations"]) >= 3 and all(e["audit_proof"] for e in inv["revocations"])
    fp = inv["key"]["fingerprint"]
    empty = dict(inv, revocations=[])
    cases = [
        ("revocations", "revocations", inv, {"fingerprints": [fp]}),
        ("revocations, nothing pinned", "revocations", inv, {}),
        ("revocations, another key pinned", "revocations", inv, {"fingerprints": ["SHA256:" + "E" * 43]}),
        ("revocations, empty", "revocations", empty, {}),
        ("revocations, empty, require full", "revocations", empty, {"requireAll": True}),
    ]
    n, ok = _cross(tmp_path, cases, mutants=50, seed=17)
    assert ok >= 3 and n > 200


async def test_trace_records(client, admin_token, tmp_path):
    from tests.conftest import auth_headers
    from tests.delegation_helpers import delegation_body
    from tests.test_pvp_receipts import _act, _agent

    h = auth_headers(admin_token)
    agent = await _agent(client, admin_token)
    action_id = await _act(client, admin_token, agent)
    one = (await client.get(f"/api/v1/pvp/receipts/{action_id}/trace", headers=h)).json()
    root, worker = await _agent(client, admin_token), await _agent(client, admin_token)
    d = await client.post(f"/api/v1/agents/{root['id']}/delegate",
                          json=delegation_body(root, worker["id"], "report", ["read"], tools=["db.read"]), headers=h)
    chain_id = d.json()["chain_id"]
    for i in range(2):
        await _act(client, admin_token, worker, inp={"q": i}, chain_id=chain_id)
    chain = (await client.get(f"/api/v1/pvp/chains/{chain_id}/trace", headers=h)).json()
    cases = [
        ("trace, one action", "trace", one, {}),
        ("trace, its key pinned", "trace", one, {"fingerprints": [tool.check_trace(one, tool.Trust())[1]]}),
        ("trace, another key pinned", "trace", one, {"fingerprints": ["SHA256:" + "F" * 43]}),
        ("trace, a chain", "trace", chain, {}),
    ]
    n, ok = _cross(tmp_path, cases, mutants=60, seed=19)
    assert ok >= 3 and n > 200


async def test_approval_vs_state(client, admin_token, approver_token, db_session, tmp_path):
    """A call approved in one state ran in it; the same call came again in
    another, a person refused it: the receipt and the incident bundle, and
    altered copies, through both verifiers."""
    from sqlalchemy import select

    from app.core.agent_signing import content_hash
    from app.models.agent_action import AgentIncident
    from app.services import audit_proofs
    from tests import signer
    from tests.conftest import auth_headers
    from tests.test_approval_state import INP, S1, S2, _approve, _check, _held, _record
    from tests.test_incident_bundle import _bundle

    agent, held = await _held(client, admin_token)
    assert (await _approve(client, approver_token, held)).status_code == 200
    ran = await _record(client, agent, (await _check(client, agent, INP, S1))["check_id"], INP, output={"ok": 1})
    # held again, approved in S1 - but by the repeat the state is S2
    other = dict(INP, amount=7)
    first = await _check(client, agent, other, S1)
    assert first["decision"] == "pending_approval"
    held1 = await _record(client, agent, first["check_id"], other)
    assert (await signer.approve(client, approver_token, held1["id"], content_hash(other),
                                 state_sha256=content_hash(S1))).status_code == 200
    again = await _check(client, agent, other, S2)
    assert again["reason_code"] == "approval.state_changed"
    held2 = await _record(client, agent, again["check_id"], other)
    assert (await signer.deny(client, approver_token, held2["id"], "the invoice is paid")).status_code == 200
    await audit_proofs.checkpoint(db_session, agent["org_id"])
    receipt = (await client.get(f"/api/v1/pvp/receipts/{ran['id']}", headers=auth_headers(admin_token))).json()
    assert receipt["action"]["state"]["by"] == "agent" and receipt["seal"] is not None
    incident = (await db_session.execute(select(AgentIncident).where(
        AgentIncident.agent_id == agent["id"]).order_by(AgentIncident.id.desc()))).scalars().first()
    bundle = await _bundle(client, admin_token, incident.id)
    assert any(c.get("state_sha256") for c in bundle["checks"])
    assert any(a["action"].get("state_sha256") for a in bundle["approvals"])
    def changed(doc, change):
        doc = copy.deepcopy(doc)
        change(doc)
        return doc

    stated = next(i for i, c in enumerate(bundle["checks"]) if c.get("state_sha256"))
    decided = next(i for i, a in enumerate(bundle["approvals"]) if a["action"].get("state_sha256"))
    cases = [("receipt in a state", "receipt", receipt, {}),
             ("incident with states", "incident", bundle, {}),
             ("approval in another state", "receipt",
              changed(receipt, lambda d: d["approval"]["statement"].update(state_sha256="1" * 64)), {}),
             ("approval of no state", "receipt",
              changed(receipt, lambda d: d["approval"]["statement"].pop("state_sha256")), {}),
             ("check in another state", "receipt",
              changed(receipt, lambda d: d["check"].update(state_sha256=None)), {}),
             ("check state read by a gateway", "incident",
              changed(bundle, lambda d: d["checks"][stated].update(state_by="mcp_gateway")), {}),
             ("check state a number", "incident",
              changed(bundle, lambda d: d["checks"][stated].update(state_sha256=5)), {}),
             ("check state empty", "incident",
              changed(bundle, lambda d: d["checks"][stated].update(state_sha256="")), {}),
             ("decision in another state", "incident",
              changed(bundle, lambda d: d["approvals"][decided]["action"].update(state_sha256="2" * 64)), {})]
    n, ok = _cross(tmp_path, cases, mutants=40, seed=17)
    assert ok >= 3 and n > 300
