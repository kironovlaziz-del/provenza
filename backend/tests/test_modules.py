# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Modules (app/core/modules.py, docs/modules.md), with a real installed package
(entry point and all) made for the test, in processes of their own:

  - installed but not listed: nothing of it is imported;
  - listed: its routes are under /api/v1/modules/<name>, its tasks reach the
    worker and the schedule, its tables are migrated apart from Provenza's;
  - listed but missing, broken or made for another interface: no start.
"""

import asyncio
import json
import os
import secrets
import subprocess
import sys
import textwrap
from pathlib import Path

import asyncpg
import pytest

from app.core import modules
from app.core.config import settings
from tests.conftest import auth_headers

BACKEND = Path(__file__).resolve().parents[1]

DESCRIPTOR = """
from app.core.modules import Module
module = Module(name="example", version="0.1.0", interface={interface}, router="pvz_example.api:router",
                tasks=("pvz_example.tasks",), schedule={{"tidy": {{"task": "{task}", "schedule": 60.0}}}},
                migrations="pvz_example:migrations", audit_signer="pvz_example.api:SIGNER",
                in_use="pvz_example.api:in_use")
"""
API = """
from fastapi import APIRouter, Depends
from app.api.deps import require_role
from app.models.user import UserRole
router = APIRouter()
SIGNER = "the signer"

async def in_use(db):
    return ["needed"]

@router.get("/hello")
async def hello(user=Depends(require_role(UserRole.admin))):
    return {"org_id": user.org_id}
"""
TASKS = """
from app.core.celery_app import celery_app

@celery_app.task(name="example.tidy")
def tidy():
    return "tidy"
"""
MIGRATION = """
import sqlalchemy as sa
from alembic import op
revision, down_revision, branch_labels, depends_on = "ex0001", None, None, None

def upgrade():
    op.create_table("example_notes", sa.Column("id", sa.Integer, primary_key=True),
                    sa.Column("org_id", sa.Integer, sa.ForeignKey("organizations.id"), nullable=False))

def downgrade():
    op.drop_table("example_notes")
"""


def _package(root: Path, descriptor: str) -> Path:
    pkg = root / "pvz_example"
    (pkg / "migrations").mkdir(parents=True)
    (pkg / "__init__.py").write_text(descriptor)
    (pkg / "api.py").write_text(API)
    (pkg / "tasks.py").write_text(TASKS)
    (pkg / "migrations" / "ex0001_notes.py").write_text(MIGRATION)
    info = root / "pvz_example-0.1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: pvz-example\nVersion: 0.1.0\n")
    (info / "entry_points.txt").write_text("[provenza.modules]\nexample = pvz_example:module\n")
    return root


@pytest.fixture
def example(tmp_path):
    return _package(tmp_path, DESCRIPTOR.format(interface=modules.INTERFACE, task="example.tidy"))


def _run(root, *args, listed="example", **env):
    return subprocess.run([sys.executable, *args], cwd=BACKEND, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "PYTHONPATH": str(root), "PROVENZA_MODULES": listed, **env})


def _python(root, code, **kw):
    return _run(root, "-c", textwrap.dedent(code), **kw)


INSPECT = """
import json, sys
from app.main import app
from app.core.celery_app import celery_app
celery_app.loader.import_default_modules()      # what a worker does when it starts
print(json.dumps({"paths": [p for p in app.openapi()["paths"] if "/modules/" in p],
                  "imported": "pvz_example" in sys.modules,
                  "task": "example.tidy" in celery_app.tasks,
                  "beat": [k for k in celery_app.conf.beat_schedule if k.startswith("module.")],
                  "core_beat": "audit-checkpoints" in celery_app.conf.beat_schedule}))
"""


def test_a_listed_module_adds_its_routes_tasks_and_schedule(example):
    r = _python(example, INSPECT)
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout.splitlines()[-1])
    assert got == {"paths": ["/api/v1/modules/example/hello"], "imported": True, "task": True,
                   "beat": ["module.example.tidy"], "core_beat": True}


def test_an_installed_module_that_is_not_listed_is_not_imported(example):
    r = _python(example, INSPECT, listed="")
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout.splitlines()[-1])
    assert got == {"paths": [], "imported": False, "task": False, "beat": [], "core_beat": True}


@pytest.mark.parametrize("entry", ["app.main", "app.core.celery_app"])
def test_the_server_and_the_worker_do_not_start_without_a_listed_module(tmp_path, entry):
    r = _python(tmp_path, f"import {entry}")
    assert r.returncode != 0 and "listed in PROVENZA_MODULES but not installed" in r.stderr


@pytest.mark.parametrize("descriptor,why", [
    (DESCRIPTOR.format(interface=modules.INTERFACE + 1, task="example.tidy"), "was made for module interface"),
    (DESCRIPTOR.format(interface=modules.INTERFACE, task="audit.checkpoint"), "must be named example.<task>"),
    ("module = object()", "is not a provenza Module"),
    ("import nothing_like_this", "could not be loaded"),
])
def test_a_module_that_cannot_be_used_stops_the_start(tmp_path, descriptor, why):
    r = _python(_package(tmp_path, descriptor), "import app.core.celery_app")
    assert r.returncode != 0 and why in r.stderr


def test_a_broken_router_stops_the_start(example):
    (example / "pvz_example" / "api.py").write_text("router = None")
    r = _python(example, "import app.main")
    assert r.returncode != 0 and "is not an APIRouter" in r.stderr


def test_the_holder_of_an_audit_key_is_the_listed_module_s(example):
    r = _python(example, "from app.core import modules; print(modules.audit_signer('example'))")
    assert r.returncode == 0 and r.stdout.splitlines()[-1] == "the signer", r.stderr
    r = _python(example, "from app.core import modules; modules.audit_signer('example')", listed="")
    assert r.returncode != 0 and "holds an audit key but is not in PROVENZA_MODULES" in r.stderr


def test_what_says_that_a_module_is_needed(example):
    code = "from app.core import modules; print([(n, f.__name__) for n, f in modules.in_use().items()])"
    assert _python(example, code).stdout.splitlines()[-1] == "[('example', 'in_use')]"
    assert _python(example, code, listed="").stdout.splitlines()[-1] == "[]"
    (example / "pvz_example" / "api.py").write_text(API.replace("async def in_use", "async def other"))
    r = _run(example, "scripts/modules_check.py", "load")
    assert r.returncode == 1 and "in_use" in r.stderr


@pytest.mark.asyncio
async def test_a_module_may_refuse_a_lift(client, admin_token, monkeypatch):
    from app.core.errors import api_error
    from tests import signer
    from tests.test_kill_switch import _agent, _code, _status, _stop

    asked, refuse = [], True

    async def guard(db, user, event, terms):
        asked.append((user.email, event.id, terms))
        if refuse:
            raise api_error(409, "example.not_yet")

    monkeypatch.setattr(modules, "lift_guards", lambda: [guard])
    a = await _agent(client, admin_token)
    stop = (await _stop(client, admin_token, "agent", a["id"])).json()["id"]
    r = await signer.lift_stop(client, admin_token, stop, "checked")
    assert r.status_code == 409 and _code(r) == "example.not_yet" and len(asked) == 1
    refuse = False
    s = await signer.signer(client, admin_token)
    url, h = f"/api/v1/kill-switch/events/{stop}/lift", signer.auth(admin_token)
    st = (await client.post(url + "/statement", json={"reason": "checked"}, headers=h)).json()["statement"]
    refuse = True       # asked again with the signature: a statement from before does not get past it
    body = {"reason": "checked", "statement": st, "signature": s.sign(st)}
    assert (await client.post(url, json=body, headers=h)).status_code == 409
    assert await _status(client, admin_token, a["id"]) == "suspended"
    refuse = False
    r = await client.post(url, json=body, headers=h)
    assert r.status_code == 200 and not r.json()["active"], r.text
    assert asked[-1][1:] == (stop, None)


@pytest.mark.parametrize("listed", ["Example", "a-b", "../x", "example,example"])
def test_bad_lists_are_refused(monkeypatch, listed):
    monkeypatch.setattr(settings, "PROVENZA_MODULES", listed)
    with pytest.raises(modules.ModuleError):
        modules._listed()


def test_a_module_s_tables_are_migrated_apart_from_provenza_s(example):
    db = f"provenza_modules_{secrets.token_hex(4)}"
    args = dict(host=settings.POSTGRES_HOST, port=int(settings.POSTGRES_PORT), user=settings.POSTGRES_USER,
                password=settings.POSTGRES_PASSWORD)

    async def sql(stmt, database="postgres", fetch=False):
        c = await asyncpg.connect(database=database, **args)
        try:
            return await (c.fetchval(stmt) if fetch else c.execute(stmt))
        finally:
            await c.close()

    asyncio.run(sql(f'CREATE DATABASE "{db}"'))
    try:
        r = _run(example, "-m", "alembic", "upgrade", "head", POSTGRES_DB=db)
        assert r.returncode == 0, r.stderr
        core = asyncio.run(sql("SELECT version_num FROM alembic_version", db, True))
        for _ in range(2):      # again changes nothing
            r = _run(example, "scripts/migrate_modules.py", POSTGRES_DB=db)
            assert r.returncode == 0, r.stderr
        assert asyncio.run(sql("SELECT version_num FROM alembic_version_example", db, True)) == "ex0001"
        assert asyncio.run(sql("SELECT to_regclass('example_notes') IS NOT NULL", db, True))
        assert asyncio.run(sql("SELECT version_num FROM alembic_version", db, True)) == core
        # Provenza's own migrations still find their place with the module's tables there
        r = _run(example, "-m", "alembic", "upgrade", "head", POSTGRES_DB=db)
        assert r.returncode == 0, r.stderr
    finally:
        asyncio.run(sql(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)'))


@pytest.mark.asyncio
async def test_what_is_on_is_listed_for_admins_only(client, admin_token, approver_token):
    r = await client.get("/api/v1/system/modules", headers=auth_headers(admin_token))
    assert r.status_code == 200 and r.json() == {"interface": modules.INTERFACE, "modules": []}
    assert (await client.get("/api/v1/system/modules", headers=auth_headers(approver_token))).status_code == 403


@pytest.mark.asyncio
async def test_the_public_demo_is_shown_without_modules(client, db_session, org_and_users, admin_token, monkeypatch):
    from fastapi import Depends

    from app.api.deps import get_current_user
    from app.main import app
    from app.models.user import UserRole
    from tests.test_oversight_roles import _token_for

    demo = auth_headers(await _token_for(client, db_session, org_and_users, UserRole.auditor))
    monkeypatch.setattr(modules, "active", lambda: (modules.Module(name="example", version="1", interface=modules.INTERFACE),))
    monkeypatch.setattr(settings, "DEMO_ACCOUNTS", "auditor@test.example.com")
    before = list(app.router.routes)
    app.add_api_route("/api/v1/modules/example/thing", lambda user=Depends(get_current_user): {"ok": True})
    try:
        assert (await client.get("/api/v1/system/modules", headers=demo)).json()["modules"] == []
        assert (await client.get("/api/v1/modules/example/thing", headers=demo)).status_code == 404
        # everyone else is told, and answered; an auditor who is not the demo too
        monkeypatch.setattr(settings, "DEMO_ACCOUNTS", "someone@else.example")
        for h in (demo, auth_headers(admin_token)):
            assert (await client.get("/api/v1/system/modules", headers=h)).json()["modules"] == [
                {"name": "example", "version": "1"}]
            assert (await client.get("/api/v1/modules/example/thing", headers=h)).status_code == 200
    finally:
        app.router.routes[:] = before
