# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Used by `provenza module` and the upgrade (deploy/scripts/lib.sh).

    python scripts/modules_check.py load            the modules in PROVENZA_MODULES work with this server
    python scripts/modules_check.py in-use NAME...  these can be switched off: none holds an audit
                                                    key (or one proposed) or says it is needed
"""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def load() -> str:
    """Everything the API, the worker and the migrations will load, loaded."""
    import importlib

    from app.core import modules

    try:
        import app.main  # noqa: F401  (the routers)
        for m in modules.active():
            for task in m.tasks:
                importlib.import_module(task)
            if m.migrations is not None:
                modules._directory(m)
            if m.audit_signer is not None:
                modules.audit_signer(m.name)
        modules.sensor_places()
        modules.lift_guards()
        modules.team_admins()
        modules.in_use()
    except Exception as exc:
        return f"{type(exc).__name__}: {exc}"
    return ""


async def in_use(names: list[str]) -> list[str]:
    """Why the modules cannot be switched off."""
    from sqlalchemy import select

    from app.core import modules
    from app.core.database import AsyncSessionLocal
    from app.models.audit_log import AuditKeyRotation, AuditSigningKey
    from app.models.organization import Organization
    from app.services.audit_proofs import current_key

    out = []
    async with AsyncSessionLocal() as db:
        for org in (await db.execute(select(Organization).order_by(Organization.id))).scalars().all():
            key = await current_key(db, org.id, create=False)
            if key is not None and key.held_by in names:
                out.append(f"{key.held_by} holds the audit key of {org.name}: change it to a key held on this server first")
            for held in (await db.execute(
                    select(AuditSigningKey.held_by).join(AuditKeyRotation, AuditKeyRotation.new_key_id == AuditSigningKey.id)
                    .where(AuditKeyRotation.org_id == org.id, AuditKeyRotation.status == "pending",
                           AuditSigningKey.held_by.in_(names)))).scalars():
                out.append(f"a key of {held} is proposed as the audit key of {org.name}: cancel that change first")
        for name, why in modules.in_use().items():
            if name in names:
                out += await why(db)
    return out


if __name__ == "__main__":
    if sys.argv[1:] == ["load"]:
        problems = [p for p in [load()] if p]
    elif len(sys.argv) > 2 and sys.argv[1] == "in-use":
        problems = asyncio.run(in_use(sys.argv[2:]))
    else:
        sys.exit(__doc__)
    for p in problems:
        print(p, file=sys.stderr)
    sys.exit(1 if problems else 0)
