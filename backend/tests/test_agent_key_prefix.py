# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Agent keys a secret scanner can recognise: every key Provenza issues to an
agent - at registration, enrollment and rotation - starts with pvz_agent_,
and a key issued before the prefix existed keeps working.
"""

import json
import re
import secrets
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import update

from app.core.security import hash_api_key
from app.models.agent import Agent
from tests.conftest import auth_headers
from tests.enrollment_helpers import enroll
from tests.test_agent_identity import _agent

pytestmark = pytest.mark.asyncio

KEY = re.compile(r"^pvz_agent_[A-Za-z0-9_-]{43}$")
# the rule docs/security-model.md gives for gitleaks and GitHub custom patterns
RULE = re.compile(r"\b(?:pvz_(?:agent|sensor|proxy|enr|scim)_|pvx_)[A-Za-z0-9_-]{20,}")
ME = "/api/v1/agent-identity/me"


async def test_every_issued_agent_key_carries_the_prefix(client, admin_token):
    registered = await _agent(client, admin_token)
    enrolled = await enroll(client, admin_token, name="prefixed")
    r = await client.post(f"/api/v1/agent-identity/agents/{registered['id']}/rotate", headers=auth_headers(admin_token))
    assert r.status_code == 200, r.text
    rotated = r.json()["api_key"]
    keys = [registered["api_key"], enrolled["api_key"], rotated]
    assert all(KEY.match(k) for k in keys), keys
    assert len(set(keys)) == 3
    # the scanners' rule finds each one inside ordinary text
    assert all(RULE.search(f'export PROVENZA_AGENT_KEY="{k}"') for k in keys)
    for k in (enrolled["api_key"], rotated):
        assert (await client.get(ME, headers={"X-Agent-Key": k})).status_code == 200


async def test_a_key_from_before_the_prefix_keeps_working(client, admin_token, db_session):
    a = await _agent(client, admin_token)
    legacy = secrets.token_urlsafe(32)                 # what Provenza issued before
    await db_session.execute(update(Agent).where(Agent.id == a["id"]).values(api_key_hash=hash_api_key(legacy)))
    await db_session.commit()
    assert (await client.get(ME, headers={"X-Agent-Key": legacy})).status_code == 200
    assert (await client.get(ME, headers={"X-Agent-Key": "pvz_agent_" + legacy})).status_code == 401


def test_the_browser_extension_flags_a_provenza_key():
    scanner = Path(__file__).resolve().parents[2] / "extension" / "shared" / "scanner.js"
    script = ("const m = require(" + json.dumps(str(scanner)) + ");"
              "const k = 'pvz_agent_' + 'Ab9-_'.repeat(9);"
              "process.stdout.write(JSON.stringify(m.scanTextForPII('my key ' + k).map(f => f.type)));")
    try:
        out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    except FileNotFoundError:
        pytest.skip("node is not installed")
    assert out.returncode == 0, out.stderr
    assert out.stdout == '["provenza_key"]'
