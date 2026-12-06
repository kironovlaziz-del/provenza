# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The outside monitor (tools/provenza_audit.py watch) and the export key it
reads with (scope audit_monitor): what the key may read and nothing more,
and every way the monitor raises an alert - a rewritten or rolled-back
history, an audit key nobody confirmed, records left unsigned, Rekor going
silent, a revocation leaving the list - against this server's own answers.
"""

import asyncio
import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from app.services.audit_service import AuditService
from tests.conftest import auth_headers
from tests.test_audit_key_rotation import _propose, admin2_token, no_notice  # noqa: F401
from tests.test_audit_publish import rekor  # noqa: F401
from tests.test_kill_switch import _agent, _stop
from tests.test_manifest_revocation import _manifest

pytestmark = pytest.mark.asyncio

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("provenza_audit_tool_watch", ROOT / "tools" / "provenza_audit.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

A = "/api/v1/audit-logs"
X = "/api/v1/export-keys/"


async def _key(client, token, scope="audit_monitor"):
    r = await client.post(X, json={"name": "monitor", "scope": scope}, headers=auth_headers(token))
    assert r.status_code == 201, r.text
    assert r.json()["scope"] == scope
    return r.json()["api_key"]


async def _seed(db, org_id, n=3):
    for i in range(n):
        await AuditService(db).log(org_id, None, "policy", i, "updated", {"i": i})


async def _checkpoint(client, token):
    r = await client.post(f"{A}/checkpoints", headers=auth_headers(token))
    assert r.status_code == 200, r.text
    return r.json()


def _no_rekor(entry):
    raise OSError("no network in tests")


async def _watch(client, key, state, **kw):
    """watch_once in a thread, its requests answered by this server through
    the test client on the running loop."""
    loop = asyncio.get_running_loop()

    def fetch(path):
        r = asyncio.run_coroutine_threadsafe(client.get(path, headers={"X-Export-Key": key}), loop).result()
        if r.status_code != 200:
            raise tool.WatchAlert(f"the server answered {r.status_code} to {path}")
        return r.json()

    kw.setdefault("rekor", _no_rekor)
    return await asyncio.to_thread(tool.watch_once, state, fetch, **kw)


async def test_the_monitor_key_reads_the_log_s_proofs_and_nothing_else(client, admin_token, approver_token,
                                                                       db_session, org_and_users):
    await _seed(db_session, org_and_users["org"].id)
    cp = await _checkpoint(client, admin_token)
    key = await _key(client, admin_token)
    h = {"X-Export-Key": key}
    integ = (await client.get(f"{A}/integrity", headers=h)).json()
    assert integ["checkpoint"]["root_hash"] == cp["root_hash"]
    assert (await client.get(f"{A}/checkpoints", headers=h)).status_code == 200
    assert (await client.get(f"{A}/consistency", params={"from_size": cp["tree_size"]}, headers=h)).status_code == 200
    assert (await client.get("/api/v1/agent-manifests/revocations", headers=h)).status_code == 200
    # nothing else: not the records, not the egress feed, not the JSON lines
    for path in (f"{A}/", "/api/v1/egress-sensor/events", "/api/v1/agent-manifests/revocations.jsonl", "/api/v1/agents/"):
        assert (await client.get(path, headers=h)).status_code == 401, path
    # a SIEM key does not read the log; only an admin makes keys, only of known scopes
    siem = await _key(client, admin_token, "egress_events")
    assert (await client.get(f"{A}/integrity", headers={"X-Export-Key": siem})).status_code == 401
    assert (await client.post(X, json={"name": "x", "scope": "everything"}, headers=auth_headers(admin_token))
            ).status_code == 422
    assert (await client.post(X, json={"name": "x", "scope": "audit_monitor"}, headers=auth_headers(approver_token))
            ).status_code == 403
    # people read as before
    assert (await client.get(f"{A}/integrity", headers=auth_headers(approver_token))).status_code == 200


async def test_the_monitor_pins_then_follows_the_log(client, admin_token, db_session, org_and_users):
    org_id = org_and_users["org"].id
    await _seed(db_session, org_id)
    cp = await _checkpoint(client, admin_token)
    key = await _key(client, admin_token)

    with pytest.raises(tool.Fail, match="first run needs --fingerprint"):
        await _watch(client, key, None)
    st, alerts, notes = await _watch(client, key, None, fingerprints=[cp["key_fingerprint"]])
    assert alerts == [] and st["checkpoint"]["tree_size"] == cp["tree_size"], (alerts, notes)

    # the log grows, a manifest is revoked: still the same history
    a = await _agent(client, admin_token)
    await _manifest(client, admin_token, a["id"])
    await _stop(client, admin_token, "agent", a["id"])
    await _checkpoint(client, admin_token)
    st2, alerts, notes = await _watch(client, key, st)
    assert alerts == [], (alerts, notes)
    assert st2["checkpoint"]["tree_size"] > st["checkpoint"]["tree_size"] and len(st2["revocations"]) == 1
    assert any("extend" in n for n in notes) and any("new Agent Manifest revocation" in n for n in notes)

    # a pinned history the server no longer has: an alert, and the pin stays
    forged = json.loads(json.dumps(st2))
    forged["checkpoint"]["root_hash"] = "00" * 32
    st3, alerts, _ = await _watch(client, key, forged)
    assert alerts and st3["checkpoint"]["root_hash"] == "00" * 32
    # more records pinned than the server now shows: rolled back
    ahead = json.loads(json.dumps(st2))
    ahead["checkpoint"]["tree_size"] += 100
    _, alerts, _ = await _watch(client, key, ahead)
    assert any("rolled back" in x for x in alerts)
    # a revocation seen before is missing now
    lost = json.loads(json.dumps(st2))
    lost["revocations"] = lost["revocations"] + ["ab" * 32]
    _, alerts, _ = await _watch(client, key, lost)
    assert any("revocation list no longer holds revocation 2" in x for x in alerts)


async def test_unsigned_records_and_a_silent_rekor_raise_alerts(client, admin_token, db_session, org_and_users):
    org_id = org_and_users["org"].id
    await _seed(db_session, org_id)
    cp = await _checkpoint(client, admin_token)
    key = await _key(client, admin_token)
    st, alerts, _ = await _watch(client, key, None, fingerprints=[cp["key_fingerprint"]])
    assert alerts == []
    await _seed(db_session, org_id, 2)          # records no checkpoint signs yet
    _, alerts, _ = await _watch(client, key, st)
    assert alerts == []                          # within --max-age
    later = tool._ts_epoch(cp["issued_at"]) + 2 * 86400
    _, alerts, notes = await _watch(client, key, st, now=later)
    assert any("record(s) are not signed by any checkpoint" in x for x in alerts), alerts
    # the organization is expected to publish, and nothing is in Rekor
    _, alerts, _ = await _watch(client, key, st, require_rekor=True)
    assert any("was ever seen published in Rekor" in x for x in alerts), alerts
    # it published before, and has been silent too long
    quiet = dict(st, rekor_seen=True, last_published=later - 3 * 86400)
    _, alerts, _ = await _watch(client, key, quiet, now=later)
    assert any("no new checkpoint was published in Rekor" in x for x in alerts)


async def test_a_new_audit_key_waits_for_a_person(client, db_session, org_and_users, admin_token,  # noqa: F811
                                                  admin2_token, no_notice):  # noqa: F811
    org_id = org_and_users["org"].id
    await _seed(db_session, org_id)
    cp = await _checkpoint(client, admin_token)
    key = await _key(client, admin_token)
    st, alerts, _ = await _watch(client, key, None, fingerprints=[cp["key_fingerprint"]])
    assert alerts == []

    rid, new_fp, old_fp = await _propose(client, admin_token)
    r = await client.post(f"{A}/keys/rotations/{rid}/approve", json={"fingerprint": new_fp},
                          headers=auth_headers(admin2_token))
    assert r.status_code == 200, r.text
    assert (await client.post(f"{A}/keys/rotations/{rid}/complete", headers=auth_headers(admin_token))
            ).status_code == 200

    st2, alerts, notes = await _watch(client, key, st)
    assert any("not confirmed" in x and "--fingerprint NEW" in x for x in alerts), alerts
    assert st2["checkpoint"]["key_fingerprint"] == old_fp        # nothing accepted
    st3, alerts, notes = await _watch(client, key, st2, fingerprints=[new_fp])
    assert alerts == [], alerts
    assert st3["checkpoint"]["key_fingerprint"] == new_fp and new_fp in st3["fingerprints"]


class _Fake(BaseHTTPRequestHandler):
    answers: dict = {}
    seen: list = []

    def do_GET(self):  # noqa: N802
        _Fake.seen.append((self.path, self.headers.get("X-Export-Key")))
        body = _Fake.answers.get(self.path.split("?")[0])
        self.send_response(200 if body is not None else 404)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode() if body is not None else b"{}")

    def do_POST(self):  # noqa: N802
        _Fake.seen.append((self.path, self.rfile.read(int(self.headers["Content-Length"])).decode()))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


def test_the_command_line_alerts_and_calls_the_webhook(tmp_path, capsys):
    srv = HTTPServer(("127.0.0.1", 0), _Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"
    try:
        (tmp_path / "key").write_text("pvx_test\n")
        args = ["watch", "--server", base, "--state", str(tmp_path / "st"), "--key-file", str(tmp_path / "key"),
                "--offline", "--webhook", base + "/hook"]
        # the server cannot be read: usage first, then an alert, posted to the webhook
        assert tool.main(args) == 2                                     # no --fingerprint on the first run
        _Fake.answers = {"/api/v1/audit-logs/integrity": {"head_seq": 3, "checkpoint": None, "unsigned_records": 3}}
        assert tool.main(args + ["--fingerprint", "SHA256:x"]) == 1
        out = capsys.readouterr().out
        assert "ALERT" in out and "no signed checkpoint" in out
        assert ("/api/v1/audit-logs/integrity", "pvx_test") in _Fake.seen
        hook = [body for path, body in _Fake.seen if path == "/hook"]
        assert hook and "no signed checkpoint" in json.loads(hook[0])["text"]
        # only https, except on this machine
        assert tool.main(["watch", "--server", "http://example.com", "--state", str(tmp_path / "st"),
                          "--key-file", str(tmp_path / "key")]) == 2
    finally:
        srv.shutdown()


async def test_rekor_receipts_are_looked_up_in_the_log_itself(client, admin_token, db_session, org_and_users,
                                                              rekor, tmp_path, monkeypatch):  # noqa: F811
    from tests.test_audit_publish import _use

    org_id = org_and_users["org"].id
    await _seed(db_session, org_id)
    assert (await _use(client, admin_token, rekor)).status_code == 200
    first = await _checkpoint(client, admin_token)
    assert (await client.post(f"{A}/publication/run", headers=auth_headers(admin_token))).json()["result"] == {
        "rekor": "published"}
    await _seed(db_session, org_id, 2)
    await _checkpoint(client, admin_token)            # newer, not published yet: the published one is found
    (tmp_path / "log.pem").write_text(rekor.pem)
    monkeypatch.setattr(tool, "SIGSTORE_REKOR_LOG_ID", rekor.log_id)   # this log stands in for Sigstore's
    key = await _key(client, admin_token)
    held = {}

    def lookup(entry):
        return {"uuid": held.get(entry["logIndex"], entry)}

    st, alerts, notes = await _watch(client, key, None, fingerprints=[first["key_fingerprint"]],
                                     rekor_keys=[str(tmp_path / "log.pem")], rekor=lookup, require_rekor=True)
    assert alerts == [], (alerts, notes)
    assert st["rekor_seen"] and st["last_published"] and any("looked up online" in n for n in notes)

    # the server's receipt is not what the log holds at that index
    held[0] = {"body": "eyJ4IjoxfQ==", "integratedTime": 1, "logIndex": 0}
    _, alerts, _ = await _watch(client, key, st, rekor_keys=[str(tmp_path / "log.pem")], rekor=lookup)
    assert any("its receipt is not what the public log holds" in x for x in alerts), alerts
    # no network: the receipt still verified offline, and that is said
    _, alerts, notes = await _watch(client, key, st, rekor_keys=[str(tmp_path / "log.pem")])
    assert alerts == [] and any("not looked up online" in n for n in notes)
