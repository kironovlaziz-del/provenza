"""
An organization always keeps an active admin: nobody else can manage users,
sign policy releases or lift a stop. Every path that demotes or switches off
an admin (the role and status endpoints, SCIM) calls `lock_active_admins`
before it reads the user it changes, then refuses when `remaining_admins`
is empty.
"""

from typing import List

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User, UserRole


async def lock_active_admins(db: AsyncSession, org_id: int) -> List[int]:
    """The ids of the organization's active admins, their rows locked (FOR UPDATE).

    Disabled admins are not included. The rows are locked in id order, so two
    callers cannot deadlock, until the caller's transaction ends: two admins
    demoting or disabling each other at once run one after the other. A caller
    must read the user it changes after this call, not before, so that it sees
    what the caller ahead of it committed.
    """
    result = await db.execute(
        select(User.id)
        .where(
            User.org_id == org_id,
            User.role == UserRole.admin.value,
            User.status == "active",
        )
        .order_by(User.id)
        .with_for_update()
    )
    return list(result.scalars().all())


def remaining_admins(active_admin_ids: List[int], changing_user_id: int) -> List[int]:
    """The active admins left once `changing_user_id` stops being one."""
    return [user_id for user_id in active_admin_ids if user_id != changing_user_id]
