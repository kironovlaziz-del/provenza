"""
E-mail addresses are stored lower-cased and compared lower-cased everywhere:
sign-up, invite and password login used to compare them exactly, while SSO and
SCIM compared them lower-cased (issue #271). The unique index on
(org_id, lower(email)) and its Alembic migration are covered here too.
"""

import importlib.util
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.models.user import User
from tests.conftest import _create_org_with_admin_and_approver, _login, auth_headers

USERS = "/api/v1/users"
MIGRATION = (Path(__file__).resolve().parents[1] / "alembic" / "versions"
             / "b7d9f1a3c5e8_users_email_case_insensitive.py")


async def _invite(client, token, email):
    return await client.post(
        f"{USERS}/invite",
        json={"email": email, "name": "Case Test", "password": "TestPass123!", "role": "user"},
        headers=auth_headers(token),
    )


async def test_invite_stores_the_address_lower_cased(client, admin_token, db_session):
    r = await _invite(client, admin_token, "Case.Test@Example.com")
    assert r.status_code == 200, r.text
    assert r.json()["email"] == "case.test@example.com"
    stored = (await db_session.execute(select(User.email).where(User.id == r.json()["id"]))).scalar_one()
    assert stored == "case.test@example.com"


async def test_invite_refuses_the_same_address_in_another_case(client, admin_token):
    assert (await _invite(client, admin_token, "Case.Test@example.com")).status_code == 200
    for again in ("case.test@example.com", "CASE.TEST@EXAMPLE.COM", "Case.Test@example.com"):
        r = await _invite(client, admin_token, again)
        assert r.status_code == 400, (again, r.text)


async def test_invite_refuses_an_existing_mixed_case_row(client, admin_token, org_and_users, db_session):
    # a row written before this change, in mixed case
    db_session.add(User(org_id=org_and_users["org"].id, email="Legacy.User@example.com", name="Legacy",
                        hashed_password="!", role="user", status="active"))
    await db_session.flush()
    assert (await _invite(client, admin_token, "legacy.user@example.com")).status_code == 400


async def test_login_ignores_the_case_of_the_address(client, admin_token, org_and_users):
    slug = org_and_users["org"].slug
    assert (await _invite(client, admin_token, "Mixed.Case@example.com")).status_code == 200
    for typed in ("mixed.case@example.com", "MIXED.CASE@EXAMPLE.COM", "Mixed.Case@example.com"):
        r = await client.post("/api/v1/auth/login",
                              json={"org_slug": slug, "email": typed, "password": "TestPass123!"})
        assert r.status_code == 200, (typed, r.text)


async def test_login_finds_a_row_stored_in_mixed_case(client, org_and_users, db_session):
    from app.core.security import get_password_hash

    db_session.add(User(org_id=org_and_users["org"].id, email="Old.Row@example.com", name="Old",
                        hashed_password=get_password_hash("TestPass123!"), role="user", status="active"))
    await db_session.flush()
    await _login(client, org_and_users["org"].slug, "old.row@example.com", "TestPass123!")


async def test_signup_stores_the_address_lower_cased(client):
    r = await client.post("/api/v1/users/register", json={
        "org_name": "Case Org", "org_slug": "case-org", "email": "Boss.Person@Example.com",
        "name": "Boss", "password": "TestPass123!"})
    assert r.status_code == 200, r.text
    assert r.json()["email"] == "boss.person@example.com"
    await _login(client, "case-org", "BOSS.PERSON@example.com", "TestPass123!")


async def test_the_database_refuses_two_addresses_that_differ_by_case(org_and_users, db_session):
    org_id = org_and_users["org"].id
    db_session.add(User(org_id=org_id, email="dup@example.com", name="A", hashed_password="!"))
    await db_session.flush()
    async with db_session.begin_nested():
        db_session.add(User(org_id=org_id, email="DUP@example.com", name="B", hashed_password="!"))
        with pytest.raises(IntegrityError):
            await db_session.flush()
    # the same address in another organization is fine
    other = await _create_org_with_admin_and_approver(
        db_session, org_slug="other-org", admin_email="a@other.example.com", approver_email="b@other.example.com")
    db_session.add(User(org_id=other["org"].id, email="DUP@example.com", name="C", hashed_password="!"))
    await db_session.flush()


# --- the migration ----------------------------------------------------------------

def _migration():
    spec = importlib.util.spec_from_file_location("email_case_migration", MIGRATION)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(connection, fn):
    with Operations.context(MigrationContext.configure(connection)):
        fn()


async def _as_before_the_migration(db_session):
    """Put the users table back as it was: the plain unique constraint."""
    await db_session.execute(text("DROP INDEX uq_users_org_lower_email"))
    await db_session.execute(text("ALTER TABLE users ADD CONSTRAINT uq_users_org_email UNIQUE (org_id, email)"))


async def _emails(db_session, org_id):
    rows = await db_session.execute(select(User.email).where(User.org_id == org_id).order_by(User.id))
    return [r[0] for r in rows]


async def test_migration_lower_cases_rows_and_swaps_the_constraint(org_and_users, db_session):
    org_id = org_and_users["org"].id
    await _as_before_the_migration(db_session)
    db_session.add(User(org_id=org_id, email="Mixed.Case@Example.com", name="M", hashed_password="!"))
    await db_session.flush()

    await (await db_session.connection()).run_sync(lambda c: _run(c, _migration().upgrade))

    assert await _emails(db_session, org_id) == [
        "admin@test.example.com", "approver@test.example.com", "mixed.case@example.com"]
    names = {r[0] for r in await db_session.execute(text(
        "SELECT indexname FROM pg_indexes WHERE tablename = 'users'"))}
    assert "uq_users_org_lower_email" in names
    gone = (await db_session.execute(text(
        "SELECT count(*) FROM pg_constraint WHERE conname = 'uq_users_org_email'"))).scalar_one()
    assert gone == 0

    await (await db_session.connection()).run_sync(lambda c: _run(c, _migration().downgrade))
    back = (await db_session.execute(text(
        "SELECT count(*) FROM pg_constraint WHERE conname = 'uq_users_org_email'"))).scalar_one()
    assert back == 1


async def test_migration_stops_and_changes_nothing_on_case_duplicates(org_and_users, db_session):
    org_id = org_and_users["org"].id
    await _as_before_the_migration(db_session)
    db_session.add_all([
        User(org_id=org_id, email="Twin@example.com", name="T1", hashed_password="!"),
        User(org_id=org_id, email="twin@example.com", name="T2", hashed_password="!"),
        User(org_id=org_id, email="Other.One@example.com", name="O", hashed_password="!"),
    ])
    await db_session.flush()
    before = await _emails(db_session, org_id)

    with pytest.raises(RuntimeError) as err:
        await (await db_session.connection()).run_sync(lambda c: _run(c, _migration().upgrade))

    message = str(err.value)
    assert f"organization {org_id}" in message
    assert "Twin@example.com" in message and "twin@example.com" in message
    assert "Nothing was changed" in message
    assert "Other.One" not in message                      # only the duplicate groups are named
    assert await _emails(db_session, org_id) == before     # "Other.One@..." was not lower-cased
