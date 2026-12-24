# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Database roles and the audit tables' guard (deploy/scripts/db-roles.sql,
docs/self-hosting.md#database-roles), on a database of their own:

  - the application role reads and adds audit records and nothing else: it
    cannot change, delete or empty them, nor switch the triggers off;
  - the owner role (the migrations) changes ordinary tables freely, but every
    way to switch the append-only triggers off, replace them, rewrite a column
    or hide rows of an audit table is refused by the superuser's event trigger;
  - applying the script again changes nothing.

Needs a superuser connection and psql (as in CI); skipped otherwise.
"""

import asyncio
import os
import secrets
import shutil
import subprocess
from pathlib import Path

import asyncpg
import pytest

from app.core.config import settings

SQL = Path(__file__).resolve().parents[2] / "deploy" / "scripts" / "db-roles.sql"
pytestmark = pytest.mark.asyncio


def _conn_args(**kw):
    return dict(host=settings.POSTGRES_HOST, port=int(settings.POSTGRES_PORT), user=settings.POSTGRES_USER,
                password=settings.POSTGRES_PASSWORD, **kw)


def _apply(db, owner, app, owner_pw, app_pw):
    pre = (f"\\set owner_role {owner}\n\\set app_role {app}\n"
           f"\\set owner_password {owner_pw}\n\\set app_password {app_pw}\n")
    r = subprocess.run(["psql", "-X", "-q", "-h", settings.POSTGRES_HOST, "-p", str(settings.POSTGRES_PORT),
                        "-U", settings.POSTGRES_USER, "-d", db, "-f", "-"],
                       input=pre + SQL.read_text(), capture_output=True, text=True,
                       env={**os.environ, "PGPASSWORD": settings.POSTGRES_PASSWORD}, timeout=120)
    assert r.returncode == 0, r.stderr
    return r


@pytest.fixture(scope="module")
def roles_db():
    """A database built like a fresh install: the roles first, the schema made
    by the owner, the roles applied again after it."""
    if shutil.which("psql") is None:
        pytest.skip("psql is not installed")

    async def is_super():
        c = await asyncpg.connect(**_conn_args(database=settings.POSTGRES_DB))
        try:
            return await c.fetchval("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        finally:
            await c.close()

    if not asyncio.run(is_super()):
        pytest.skip("the test database user is not a superuser")

    tag = secrets.token_hex(4)
    db, owner, app = f"provenza_roles_{tag}", f"pvz_owner_{tag}", f"pvz_app_{tag}"
    owner_pw, app_pw = secrets.token_hex(16), secrets.token_hex(16)

    async def admin(*stmts, database=settings.POSTGRES_DB):
        c = await asyncpg.connect(**_conn_args(database=database))
        try:
            for s in stmts:
                await c.execute(s)
        finally:
            await c.close()

    async def build():
        from sqlalchemy.ext.asyncio import create_async_engine
        from sqlalchemy.pool import NullPool

        from app.core.database import Base
        import app.models  # noqa: F401  (every table)

        url = (f"postgresql+asyncpg://{owner}:{owner_pw}@{settings.POSTGRES_HOST}:{settings.POSTGRES_PORT}/{db}")
        engine = create_async_engine(url, poolclass=NullPool)
        try:
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
        finally:
            await engine.dispose()

    asyncio.run(admin(f'CREATE DATABASE "{db}"'))
    try:
        _apply(db, owner, app, owner_pw, app_pw)        # before the migrations: an empty database
        asyncio.run(build())                             # the migrations, as the owner
        _apply(db, owner, app, owner_pw, app_pw)        # after them
        yield {"db": db, "owner": (owner, owner_pw), "app": (app, app_pw),
               "apply": lambda: _apply(db, owner, app, owner_pw, app_pw)}
    finally:
        asyncio.run(admin(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE)'))
        asyncio.run(admin(f'DROP ROLE IF EXISTS "{owner}"', f'DROP ROLE IF EXISTS "{app}"'))


async def _as(roles_db, who):
    user, pw = roles_db[who]
    return await asyncpg.connect(host=settings.POSTGRES_HOST, port=int(settings.POSTGRES_PORT), user=user,
                                 password=pw, database=roles_db["db"])


async def _super(roles_db):
    return await asyncpg.connect(**_conn_args(database=roles_db["db"]))


async def _org_and_record(c):
    org = await c.fetchval("INSERT INTO organizations (name, slug) VALUES ('Roles', $1) RETURNING id",
                           "roles-" + secrets.token_hex(3))
    rec = await c.fetchval(
        "INSERT INTO ai_audit_logs (org_id, entity_type, action, seq, prev_hash, record_hash) "
        "VALUES ($1, 'policy', 'created', 1, repeat('0', 64), repeat('a', 64)) RETURNING id", org)
    return org, rec


async def test_the_application_reads_and_adds_audit_records_and_nothing_else(roles_db):
    c = await _as(roles_db, "app")
    try:
        org, rec = await _org_and_record(c)
        assert await c.fetchval("SELECT action FROM ai_audit_logs WHERE id = $1", rec) == "created"
        # an ordinary table: read and write
        await c.execute("UPDATE organizations SET name = 'Renamed' WHERE id = $1", org)
        for stmt in ("UPDATE ai_audit_logs SET action = 'deleted'",
                     "DELETE FROM ai_audit_logs",
                     "TRUNCATE ai_audit_logs",
                     "UPDATE audit_checkpoints SET root_hash = 'x'",
                     "DELETE FROM agent_key_revocations",
                     "UPDATE agent_manifest_revocations SET reason = 'OTHER'",
                     "ALTER TABLE ai_audit_logs DISABLE TRIGGER ALL",
    "ALTER TABLE ai_audit_logs DISABLE TRIGGER USER",
                     "DROP TRIGGER ai_audit_logs_append_only ON ai_audit_logs",
                     "CREATE TABLE app_made (x int)",
                     "UPDATE alembic_version SET version_num = 'x'" if await c.fetchval(
                         "SELECT to_regclass('public.alembic_version') IS NOT NULL") else "SELECT 1/0",
                     "SET session_replication_role = replica"):
            with pytest.raises((asyncpg.InsufficientPrivilegeError, asyncpg.DivisionByZeroError)):
                await c.execute(stmt)
        # the purge switch is the owner's (scripts/delete_org.py), not the application's
        async with c.transaction():
            await c.execute("SELECT set_config('provenza.allow_purge', 'on', true)")
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await c.execute("DELETE FROM ai_audit_logs WHERE id = $1", rec)
        assert await c.fetchval("SELECT count(*) FROM ai_audit_logs WHERE id = $1", rec) == 1
    finally:
        await c.close()


ATTACKS = [
    "ALTER TABLE ai_audit_logs DISABLE TRIGGER ai_audit_logs_append_only",
    "ALTER TABLE ai_audit_logs DISABLE TRIGGER ALL",
    "ALTER TABLE ai_audit_logs DISABLE TRIGGER USER",
    "ALTER TABLE ai_audit_logs ENABLE REPLICA TRIGGER ai_audit_logs_append_only",
    "DROP TRIGGER ai_audit_logs_append_only ON ai_audit_logs",
    "DROP TRIGGER audit_checkpoints_no_truncate ON audit_checkpoints",
    "ALTER TRIGGER ai_audit_logs_append_only ON ai_audit_logs RENAME TO renamed",
    "CREATE OR REPLACE TRIGGER ai_audit_logs_append_only BEFORE INSERT ON ai_audit_logs "
    "FOR EACH ROW EXECUTE FUNCTION provenza_audit_append_only()",
    "CREATE TRIGGER swallow BEFORE INSERT ON ai_audit_logs FOR EACH ROW EXECUTE FUNCTION owner_swallow()",
    "ALTER TABLE ai_audit_logs RENAME TO ai_audit_logs_old",
    "ALTER TABLE ai_audit_logs SET SCHEMA provenza_guard",
    "ALTER TABLE ai_audit_logs ALTER COLUMN action TYPE varchar(100) USING 'rewritten'",
    "ALTER TABLE ai_audit_logs ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY hide ON ai_audit_logs USING (false)",
    "CREATE RULE swallow AS ON INSERT TO ai_audit_logs DO INSTEAD NOTHING",
    "DROP TABLE agent_key_revocations",
    "DROP TABLE ai_audit_logs CASCADE",
    "CREATE OR REPLACE FUNCTION provenza_audit_append_only() RETURNS trigger LANGUAGE plpgsql "
    "AS 'BEGIN RETURN NEW; END'",
    "DROP FUNCTION provenza_audit_append_only() CASCADE",
    "DROP EVENT TRIGGER provenza_guard_ddl",
    "ALTER EVENT TRIGGER provenza_guard_ddl DISABLE",
    "DELETE FROM provenza_guard.protected",
    "SET session_replication_role = replica",
]


@pytest.mark.parametrize("stmt", ATTACKS)
async def test_the_owner_cannot_switch_the_audit_tables_guard_off(roles_db, stmt):
    c = await _as(roles_db, "owner")
    try:
        await c.execute("CREATE OR REPLACE FUNCTION owner_swallow() RETURNS trigger LANGUAGE plpgsql "
                        "AS 'BEGIN RETURN NULL; END'")
        with pytest.raises(asyncpg.PostgresError) as e:
            await c.execute(stmt)
        assert isinstance(e.value, (asyncpg.InsufficientPrivilegeError, asyncpg.UndefinedObjectError)), \
            f"{stmt}: {type(e.value).__name__}: {e.value}"
    finally:
        await c.close()
    s = await _super(roles_db)
    try:
        assert await s.fetchval("SELECT provenza_guard.problem()") is None
        assert await s.fetchval("SELECT count(*) FROM provenza_guard.protected") == 7
    finally:
        await s.close()


async def test_the_owner_still_runs_migrations_and_purges(roles_db):
    """Ordinary tables change as before; an index on an audit table is fine;
    deleting an organization (scripts/delete_org.py) purges as the owner."""
    c = await _as(roles_db, "owner")
    try:
        await c.execute("CREATE TABLE migration_made (id serial PRIMARY KEY, x int)")
        await c.execute("ALTER TABLE organizations ADD COLUMN migration_col int")
        await c.execute("ALTER TABLE organizations DROP COLUMN migration_col")
        await c.execute("CREATE INDEX migration_idx ON ai_audit_logs (created_at)")
        await c.execute("DROP INDEX migration_idx")
        org, rec = await _org_and_record(c)
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await c.execute("UPDATE ai_audit_logs SET action = 'x' WHERE id = $1", rec)
        async with c.transaction():
            await c.execute("SELECT set_config('provenza.allow_purge', 'on', true)")
            await c.execute("DELETE FROM ai_audit_logs WHERE org_id = $1", org)
        await c.execute("DROP TABLE migration_made")
    finally:
        await c.close()
    # a table the owner made later is the application's to use
    c = await _as(roles_db, "owner")
    try:
        await c.execute("CREATE TABLE later_table (id serial PRIMARY KEY, x int)")
    finally:
        await c.close()
    a = await _as(roles_db, "app")
    try:
        await a.execute("INSERT INTO later_table (x) VALUES (1)")
        await a.execute("UPDATE later_table SET x = 2")
    finally:
        await a.close()


async def test_applying_again_changes_nothing(roles_db):
    async def snapshot():
        s = await _super(roles_db)
        try:
            return (await s.fetch("SELECT c.relname, pg_get_userbyid(c.relowner), c.relacl::text FROM pg_class c "
                                  "WHERE c.relnamespace = 'public'::regnamespace ORDER BY 1"),
                    await s.fetch("SELECT name FROM provenza_guard.protected ORDER BY 1"),
                    await s.fetchval("SELECT pg_get_userbyid(proowner) FROM pg_proc "
                                     "WHERE oid = 'provenza_audit_append_only()'::regprocedure"))
        finally:
            await s.close()

    before = await snapshot()
    roles_db["apply"]()
    after = await snapshot()
    assert before == after
    assert after[2] == settings.POSTGRES_USER          # the superuser keeps the append-only function
    assert len(after[1]) == 7


async def test_a_module_s_revision_table_is_the_owner_s(roles_db):
    """alembic_version_<name> (docs/modules.md): the application reads it, only the migrations write it."""
    o = await _as(roles_db, "owner")
    try:
        await o.execute("CREATE TABLE alembic_version_example (version_num varchar(32) PRIMARY KEY)")
    finally:
        await o.close()
    roles_db["apply"]()
    c = await _as(roles_db, "app")
    try:
        assert await c.fetchval("SELECT count(*) FROM alembic_version_example") == 0
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await c.execute("INSERT INTO alembic_version_example VALUES ('x')")
    finally:
        await c.close()
