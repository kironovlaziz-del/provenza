"""
An organization always keeps an active admin: nobody else can manage users,
sign policy releases or lift a stop. Every path that demotes or switches off
an admin asks `other_active_admin_exists` first.
"""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import User, UserRole


async def other_active_admin_exists(db: AsyncSession, org_id: int, excluding_user_id: int) -> bool:
    """Whether an active admin other than `excluding_user_id` remains in the organization.

    Disabled admins do not count. The active admin rows are locked (FOR UPDATE,
    in id order so two callers cannot deadlock) until the caller's transaction
    ends: two admins demoting each other at once run one after the other, and
    the second sees the first's change and is refused.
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
    return any(user_id != excluding_user_id for user_id in result.scalars().all())
