from typing import Any, Dict, List, Optional

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import audit_chain
from app.models.audit_log import AIAuditLog


class AuditService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self._tail = None  # (seq, record_hash) of the last record appended under the current lock

    async def log(
        self,
        org_id: int,
        actor_user_id: Optional[int],
        entity_type: str,
        entity_id: Optional[int],
        action: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> AIAuditLog:
        """Append one record to the organization's hash chain and commit.

        Appends of one organization are serialized by a transaction-level
        advisory lock, held until the commit below, so the record read as
        "last" is really the last one and committed records always form an
        unbroken prefix 1..n (the unique (org_id, seq) constraint backs this
        up). Organizations do not wait for each other.

        The caller's pending changes are flushed BEFORE the lock is taken:
        flushing them under the lock could wait on a row another transaction
        holds while that transaction waits for this lock - a deadlock."""
        await self.db.flush()
        await self._lock(org_id)
        # what this transaction revoked (an agent stopped, a manifest replaced)
        # goes in with it, just before its own record
        await self._revocations(org_id, actor_user_id)
        entry = await self._append(org_id, actor_user_id, entity_type, entity_id, action, metadata)
        await self.db.commit()
        await self.db.refresh(entry)
        return entry

    async def commit_pending(self, org_id: int, actor_user_id: Optional[int] = None) -> int:
        """Append only what the transaction noted (manifest revocations) and
        commit. Returns how many records were added."""
        await self.db.flush()
        await self._lock(org_id)
        n = await self._revocations(org_id, actor_user_id)
        await self.db.commit()
        return n

    async def _revocations(self, org_id: int, actor_user_id: Optional[int]) -> int:
        """Agent Manifest revocations the transaction noted
        (app/services/manifest_revocation.py), in a savepoint: should signing
        them fail, the transaction's own change - a stop above all - still
        goes through, and the sweep revokes them a minute later."""
        from app.core import manifest_revocation_hooks as hooks
        from app.services import manifest_revocation

        if not any(v["org_id"] == org_id for v in (self.db.info.get(hooks.PENDING) or {}).values()):
            return 0
        try:
            async with self.db.begin_nested():
                return await manifest_revocation.apply_pending(self.db, org_id, actor_user_id, self._append)
        except Exception:  # noqa: BLE001 - never let a revocation hold back what caused it
            import logging

            logging.getLogger(__name__).exception("manifest revocation failed; the sweep retries it")
            self._tail = None
            hooks.take(self.db.info, org_id)
            return 0

    async def _lock(self, org_id: int) -> None:
        self._tail = None
        await self.db.execute(
            text("SELECT pg_advisory_xact_lock(:ns, :org)"),
            {"ns": audit_chain.LOCK_APPEND, "org": int(org_id)},
        )

    async def _append(self, org_id: int, actor_user_id: Optional[int], entity_type: str,
                      entity_id: Optional[int], action: str,
                      metadata: Optional[Dict[str, Any]] = None) -> AIAuditLog:
        """One record at the end of the chain, flushed, not committed. The
        caller holds the organization's append lock."""
        last = self._tail or (await self.db.execute(
            select(AIAuditLog.seq, AIAuditLog.record_hash)
            .where(AIAuditLog.org_id == org_id)
            .order_by(AIAuditLog.seq.desc())
            .limit(1)
        )).first()
        seq = (last[0] + 1) if last else 1
        prev_hash = last[1] if last else audit_chain.GENESIS_HASH
        meta = audit_chain.normalize_metadata(metadata)
        created_at = audit_chain.now_utc()
        payload = audit_chain.record_payload(
            org_id=org_id, seq=seq, prev_hash=prev_hash, created_at=created_at,
            actor_user_id=actor_user_id, entity_type=entity_type, entity_id=entity_id,
            action=action, metadata=meta,
        )
        entry = AIAuditLog(
            org_id=org_id,
            actor_user_id=actor_user_id,
            entity_type=entity_type,
            entity_id=entity_id,
            action=action,
            metadata_json=meta,
            created_at=created_at,
            seq=seq,
            prev_hash=prev_hash,
            record_hash=audit_chain.record_hash(payload),
        )
        self.db.add(entry)
        await self.db.flush()
        self._tail = (seq, entry.record_hash)
        return entry

    async def list_logs(
        self,
        org_id: int,
        entity_type: Optional[str] = None,
        entity_id: Optional[int] = None,
        actor_user_id: Optional[int] = None,
        skip: int = 0,
        limit: int = 300,
    ) -> List[AIAuditLog]:
        query = select(AIAuditLog).where(AIAuditLog.org_id == org_id)
        if entity_type:
            query = query.where(AIAuditLog.entity_type == entity_type)
        if entity_id is not None:
            query = query.where(AIAuditLog.entity_id == entity_id)
        if actor_user_id is not None:
            query = query.where(AIAuditLog.actor_user_id == actor_user_id)
        query = query.order_by(AIAuditLog.seq.desc()).offset(skip).limit(limit)
        result = await self.db.execute(query)
        return list(result.scalars().all())
