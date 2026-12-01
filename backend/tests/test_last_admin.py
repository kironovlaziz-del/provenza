"""
An organization always keeps an active admin: the role change that demotes
the last one is refused, and disabled admins do not count
(app/services/admin_guard.py).
"""

import pytest
from sqlalchemy import event

from app.models.user import User
from tests.conftest import auth_headers

USERS = "/api/v1/users"


async def _invite_admin(client, token, email="admin2@test.example.com"):
    r = await client.post(
        f"{USERS}/invite",
        json={"email": email, "name": "Second Admin", "password": "TestPass123!", "role": "admin"},
        headers=auth_headers(token),
    )
    assert r.status_code == 200, r.text
    return r.json()["id"]


async def _set_role(client, token, user_id, role):
    return await client.put(
        f"{USERS}/{user_id}/role", json={"role": role}, headers=auth_headers(token)
    )


@pytest.mark.asyncio
async def test_sole_admin_cannot_demote_themself(client, org_and_users, admin_token):
    r = await _set_role(client, admin_token, org_and_users["admin"].id, "user")
    assert r.status_code == 409, r.text
    assert r.json()["detail"] == "user.last_admin"


@pytest.mark.asyncio
async def test_admin_cannot_demote_themself_when_the_other_admin_is_disabled(
    client, db_session, org_and_users, admin_token
):
    admin = org_and_users["admin"]
    second_id = await _invite_admin(client, admin_token)
    r = await client.put(
        f"{USERS}/{second_id}/status",
        json={"status": "disabled"},
        headers=auth_headers(admin_token),
    )
    assert r.status_code == 200, r.text

    r = await _set_role(client, admin_token, admin.id, "user")
    assert r.status_code == 409, r.text
    assert r.json()["detail"] == "user.last_admin"
    await db_session.refresh(admin)
    assert admin.role == "admin"


@pytest.mark.asyncio
async def test_admin_can_demote_themself_while_another_admin_is_active(
    client, db_session, org_and_users, admin_token
):
    admin = org_and_users["admin"]
    await _invite_admin(client, admin_token)

    r = await _set_role(client, admin_token, admin.id, "user")
    assert r.status_code == 200, r.text
    await db_session.refresh(admin)
    assert admin.role == "user"


@pytest.mark.asyncio
async def test_admin_can_demote_another_admin(client, db_session, org_and_users, admin_token):
    second_id = await _invite_admin(client, admin_token)

    r = await _set_role(client, admin_token, second_id, "approver")
    assert r.status_code == 200, r.text
    assert (await db_session.get(User, second_id)).role == "approver"


@pytest.mark.asyncio
async def test_the_check_locks_the_active_admin_rows(
    client, db_session, org_and_users, admin_token
):
    """Two admins demoting each other at once must serialize on these row locks."""
    second_id = await _invite_admin(client, admin_token)
    statements = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement)

    sync_engine = db_session.bind.sync_engine if db_session.bind else db_session.get_bind()
    event.listen(sync_engine, "before_cursor_execute", capture)
    try:
        r = await _set_role(client, admin_token, second_id, "user")
    finally:
        event.remove(sync_engine, "before_cursor_execute", capture)
    assert r.status_code == 200, r.text
    locking = [s for s in statements if "FOR UPDATE" in s]
    assert locking, statements
    assert "users.status" in locking[0] and "users.role" in locking[0]
