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
           "stop_check": "stop-check"}


def _argv(kind, path, opts):
    argv = [COMMAND[kind], str(path)]
    if kind != "release":
        for fp in opts.get("fingerprints") or []:
            argv += ["--fingerprint", fp]
    for fp in opts.get("passkeys") or []:
        argv += ["--approver-passkey" if kind == "receipt" else "--passkey", fp]
    if opts.get("agentFingerprint") and kind in ("receipt", "authority"):
        argv += ["--agent-fingerprint", opts["agentFingerprint"]]
    if opts.get("nonce") and kind == "stop_check":
        argv += [f"--nonce={opts['nonce']}"]   # a nonce may start with "-"
    if opts.get("requireAll"):
        argv += ["--require-all"] if kind in ("stop", "stop_check") else (
            ["--require-full"] if kind in ("authority", "completeness") else [])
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
    ]
    _cross(tmp_path, cases, mutants=0)


# ---------------------------------------------------------------------------- the audit vectors

def test_the_audit_vectors(tmp_path):
    """sdk/testdata/audit-vectors.json, as the page reads them: the expected
    verdict of every proof, checkpoint, consistency and key-rotation case."""
    vec = json.loads(VECTORS.read_text())
    runs = []
    for c in vec["cases"]:
        a = c["args"]
        if c["command"] not in ("verify", "checkpoint", "consistency") or "tsa_ca" in a or "rekor_key" in a \
                or "require_rekor" in a or "pinned" in a:
            continue                                     # time-stamps, Rekor and pinned files: the CLI's
        path = tmp_path / (c["name"].replace("/", "_") + ".json")
        path.write_text(json.dumps(c["document"]))
        runs.append((c, path, {"fingerprints": a.get("fingerprint") or []}))
    results = _js([{"file": str(p), "options": o} for _, p, o in runs])
    wrong = [f"{c['name']}: expected {c['expect']}, page {r['status']} ({r['headline'][:120]})"
             for (c, _, _), r in zip(runs, results) if _ok(r) != (c["expect"] == "verified")]
    assert not wrong, "\n".join(wrong)
    assert len(runs) >= 25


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
