"""Seal recorded agent actions into the signed audit log (app/pvp/seal.py)."""

import asyncio

from app.core.celery_app import celery_app
from app.core.celery_database import CelerySessionLocal


async def _run() -> dict:
    from app.pvp.seal import seal_all

    async with CelerySessionLocal() as db:
        return await seal_all(db)


@celery_app.task(name="pvp.seal_actions", ignore_result=True, expires=55)
def seal_actions_task() -> dict:
    return asyncio.run(_run())


async def _prune() -> int:
    """Nonces of signed action requests outlive their freshness window by far:
    a request older than that is refused anyway, so its nonce can go."""
    from datetime import datetime, timedelta, timezone

    from sqlalchemy import delete

    from app.models.delegation import ActionNonce

    async with CelerySessionLocal() as db:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        result = await db.execute(delete(ActionNonce).where(ActionNonce.created_at < cutoff))
        await db.commit()
        return result.rowcount or 0


@celery_app.task(name="pvp.prune_nonces", ignore_result=True, expires=600)
def prune_nonces_task() -> int:
    return asyncio.run(_prune())


async def _prune_egress_checks() -> int:
    from app.services.egress_check import prune

    async with CelerySessionLocal() as db:
        return await prune(db)


@celery_app.task(name="pvp.prune_egress_checks", ignore_result=True, expires=3600)
def prune_egress_checks_task() -> int:
    """Egress checks older than 30 days, keeping each agent's latest verdict."""
    return asyncio.run(_prune_egress_checks())


async def _sweep_ownerless() -> list:
    from app.services.offboarding import sweep_ownerless

    async with CelerySessionLocal() as db:
        return await sweep_ownerless(db)


@celery_app.task(name="pvp.sweep_ownerless_agents", ignore_result=True, expires=3000)
def sweep_ownerless_agents_task() -> list:
    """Agents whose owner is no longer an active person: disarmed, with an
    incident - also those that do not call (app/services/offboarding.py)."""
    return asyncio.run(_sweep_ownerless())


async def _sweep_manifest_revocations() -> int:
    from app.services.manifest_revocation import sweep

    async with CelerySessionLocal() as db:
        return await sweep(db)


async def _sweep_stale_manifests() -> int:
    from app.services.manifest_revocation import sweep_stale

    async with CelerySessionLocal() as db:
        return await sweep_stale(db)


@celery_app.task(name="pvp.sweep_stale_manifests", ignore_result=True, expires=250)
def sweep_stale_manifests_task() -> int:
    """Agent Manifests whose bindings changed (the tool catalog, the agent's
    tools) and were not revoked yet (app/services/manifest_revocation.py)."""
    return asyncio.run(_sweep_stale_manifests())


@celery_app.task(name="pvp.sweep_manifest_revocations", ignore_result=True, expires=50)
def sweep_manifest_revocations_task() -> int:
    """Agent Manifests of agents that are not active, or replaced by a newer
    one, revoked if they are not yet (app/services/manifest_revocation.py)."""
    return asyncio.run(_sweep_manifest_revocations())


async def _finalize_stop_receipts() -> int:
    from app.services.stop_receipt import finalize_due

    async with CelerySessionLocal() as db:
        return await finalize_due(db)


@celery_app.task(name="pvp.finalize_stop_receipts", ignore_result=True, expires=9)
def finalize_stop_receipts_task() -> int:
    """Stop receipts that are due (ACK_SECONDS after the stop) or whose
    enforcement points have all answered (app/services/stop_receipt.py)."""
    return asyncio.run(_finalize_stop_receipts())
