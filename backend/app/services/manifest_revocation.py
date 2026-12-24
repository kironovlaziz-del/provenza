# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Revoking Agent Manifests (AgenTrust Agent Manifest v0.2, section 3.7).

A manifest is withdrawn before it expires when it should no longer be
trusted:

  the agent stops being active    a kill switch or quarantine: POLICY_VIOLATION;
                                  suspended by hand, or because its owner
                                  left: OTHER; retired: AGENT_DECOMMISSION
  what it binds changed           its tool catalog, the agent's tools or
                                  identity, whether its actions wait for a
                                  person: ARTIFACT_CHANGE, at once
  a new manifest replaces it      what it binds changed: ARTIFACT_CHANGE; the
                                  audit key changed or it neared expiry:
                                  SCHEDULED_ROTATION

Every unexpired manifest of the agent is revoked, so a stopped agent holds
none that verifies. When the agent is active again, the next request for its
manifest issues a new one that names the revoked one (previous_manifest_id).
A retired agent gets no new manifest.

The record is the one the agent-manifest SDK reads (SignedRevocationRecord:
manifest_id, revoked_at, reason, revoked_by, an Ed25519 signature over the
RFC 8785 form of the first four, signer_key_id), so FileCRL, SQLiteCRL and
verify_manifest take it as it is. It is signed with the organization's audit
key, the key that signs its manifests; after the key is rotated the list is
served signed by the new one (the specification allows the issuer's
successor key), so a verifier trusts one key. While the audit key is held
outside the server, "the audit key" here is the documents key it certified
(audit_proofs.documents_key), so a stop never waits for an outside service.

The revocations of an organization form a chain: each audit record
(entity "agent_manifest_revocation", action "agent_manifest_revoked") carries
the signed record, its number (seq 1, 2, ...) and the SHA-256 of the one
before it. The audit log's signed checkpoints (published to Rekor where the
organization switched that on) cover the chain, so tools/provenza_audit.py proves offline that a list holds every
revocation from the first to the newest it names: none removed, none altered.
A revocation made after the list was issued is not in it.

Nothing here is run by hand: a flush notes an agent that left "active"
(app/core/manifest_revocation_hooks.py), AuditService.log signs and appends
the revocations in the same transaction, and sweep() catches anything a
transaction committed without an audit record, and the manifests of agents
stopped before this existed.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional

from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import manifest_revocation_hooks as hooks
from app.models.agent import Agent
from app.models.agent_manifest import AgentManifestRecord, AgentManifestRevocation
from app.services import audit_proofs, audit_signer

ENTITY = "agent_manifest_revocation"
ACTION = "agent_manifest_revoked"
INVENTORY_FORMAT = "provenza.manifest-revocations/1"
REASONS = ("KEY_COMPROMISE", "ARTIFACT_CHANGE", "POLICY_VIOLATION", "SCHEDULED_ROTATION",
           "AGENT_DECOMMISSION", "OTHER")

Append = Callable[..., Awaitable[Any]]


def _canonicalize(obj: Dict[str, Any]) -> bytes:
    from agent_manifest._canonicalize import canonicalize

    return canonicalize(obj)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _ts(dt: datetime) -> str:
    """revoked_at as the SDK signs it: datetime.isoformat() in UTC."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def signed_fields(row: AgentManifestRevocation) -> Dict[str, str]:
    return {"manifest_id": row.manifest_id, "revoked_at": _ts(row.revoked_at), "reason": row.reason,
            "revoked_by": row.revoked_by}


async def _sign(key, fields: Dict[str, str]) -> str:
    return _b64url(await audit_signer.sign_ed25519(key, _canonicalize(fields)))


def signer_key_id(key) -> str:
    """The SDK's signer_key_id: SHA-256 of the raw Ed25519 public key."""
    return hashlib.sha256(base64.b64decode(key.public_key)).hexdigest()


def reason_for(status: str, cause: Optional[str]) -> str:
    if status == "retired":
        return "AGENT_DECOMMISSION"
    if status == "quarantined":
        return "POLICY_VIOLATION"
    return cause if cause in REASONS else "OTHER"


def stopped_by_kill_switch(db: AsyncSession, agent_ids) -> None:
    hooks.note_cause(db.info, agent_ids, "POLICY_VIOLATION")


def superseded(db: AsyncSession, rec: AgentManifestRecord, reason: str) -> None:
    """A new manifest replaces rec: revoke it with the transaction's audit record."""
    hooks.note_manifest(db.info, rec.org_id, rec.manifest_id, reason)


# ---------------------------------------------------------------- reading

async def of_manifest(db: AsyncSession, manifest_id: str) -> Optional[AgentManifestRevocation]:
    return (await db.execute(select(AgentManifestRevocation).where(
        AgentManifestRevocation.manifest_id == manifest_id))).scalar_one_or_none()


async def record(row: AgentManifestRevocation, key) -> Dict[str, Any]:
    """The SDK's SignedRevocationRecord, signed by `key` (the organization's
    current audit key): the stored signature when that key made it, else
    made now by the successor key over the same fields."""
    fields = signed_fields(row)
    sig = row.signature if row.key_fingerprint == key.fingerprint else await _sign(key, fields)
    return {**fields, "revocation_signature": sig, "signer_key_id": signer_key_id(key)}


async def status(db: AsyncSession, manifest_id: str) -> Optional[Dict[str, Any]]:
    row = await of_manifest(db, manifest_id)
    if row is None:
        return None
    key = await audit_proofs.documents_key(db, row.org_id, create=False)
    if key is None:  # pragma: no cover - a revocation was signed with it
        raise RuntimeError("the organization has no audit key")
    return await record(row, key)


async def _rows(db: AsyncSession, org_id: int) -> List[AgentManifestRevocation]:
    return list((await db.execute(select(AgentManifestRevocation).where(
        AgentManifestRevocation.org_id == org_id).order_by(AgentManifestRevocation.seq))).scalars())


async def listing(db: AsyncSession, org_id: int) -> List[Dict[str, Any]]:
    """Every revocation of the organization, oldest first: the JSON lines a
    FileCRL / SQLiteCRL imports."""
    rows = await _rows(db, org_id)
    if not rows:
        return []
    key = await audit_proofs.documents_key(db, org_id)
    return [await record(r, key) for r in rows]


async def inventory(db: AsyncSession, org_id: int) -> Dict[str, Any]:
    """The list with each entry's path to a signed checkpoint: what
    tools/provenza_audit.py revocations checks."""
    from app.models.audit_log import AIAuditLog

    key = await audit_proofs.documents_key(db, org_id)
    rows = await _rows(db, org_id)
    logs = {}
    if rows:
        logs = {e: i for i, e in (await db.execute(select(AIAuditLog.id, AIAuditLog.entity_id).where(
            AIAuditLog.org_id == org_id, AIAuditLog.entity_type == ENTITY, AIAuditLog.action == ACTION))).all()}
    proofs = await audit_proofs.inclusion_proofs(db, org_id, [logs[r.id] for r in rows if r.id in logs])
    out = []
    for r in rows:
        out.append({"seq": r.seq, "agent_id": r.agent_id, "record": await record(r, key),
                    "record_sha256": r.record_sha256, "prev_record_sha256": r.prev_record_sha256,
                    "audit_proof": proofs.get(logs.get(r.id))})
    import time

    cert = await audit_proofs.certificate(db, key)
    return {"format": INVENTORY_FORMAT, "org_id": org_id, "issued_at": int(time.time()),
            "key": {"fingerprint": key.fingerprint, "public_key": key.public_key,
                    "pq_public_key": key.pq_public_key, "signer_key_id": signer_key_id(key),
                    **({"certificate": cert} if cert else {})},
            "revocations": out}


# ---------------------------------------------------------------- revoking

async def _unrevoked(db: AsyncSession, *conds) -> List[AgentManifestRecord]:
    now = datetime.now(timezone.utc)
    return list((await db.execute(
        select(AgentManifestRecord)
        .outerjoin(AgentManifestRevocation, AgentManifestRevocation.manifest_id == AgentManifestRecord.manifest_id)
        .where(AgentManifestRevocation.id.is_(None), AgentManifestRecord.expires_at > now, *conds)
        .order_by(AgentManifestRecord.id)
    )).scalars())


async def _stale(db: AsyncSession, org_id: int, *, whole_org: bool, agent_ids: List[int]) -> List[str]:
    """The unrevoked manifests of active agents (of the organization, or of
    these agents) that no longer bind what is true now. A check that fails
    is skipped - it never holds back the transaction - and sweep_stale()
    makes it again."""
    if not whole_org and not agent_ids:
        return []
    from app.services import agent_manifest

    conds = [AgentManifestRecord.org_id == org_id, AgentManifestRecord.agent_id == Agent.id, Agent.status == "active"]
    if not whole_org:
        conds.append(AgentManifestRecord.agent_id.in_(agent_ids))
    out = []
    for rec in await _unrevoked(db, *conds):
        try:
            async with db.begin_nested():
                if not await agent_manifest.still_binds(db, rec):
                    out.append(rec.manifest_id)
        except Exception:  # noqa: BLE001 - the sweep checks it again
            import logging

            logging.getLogger(__name__).exception("manifest %s: could not check its bindings", rec.manifest_id)
    return out


async def apply_pending(db: AsyncSession, org_id: int, actor_user_id: Optional[int], append: Append) -> int:
    """Revoke what this transaction noted for the organization. Called by
    AuditService with the organization's audit lock held, before the
    transaction's own record; `append` adds one audit record (no commit).
    Batched: an organization-wide stop revokes hundreds at once."""
    done = 0
    while True:
        notes = hooks.take(db.info, org_id)
        if not notes:
            return done
        reasons: Dict[str, str] = {}
        recs: List[AgentManifestRecord] = []
        agent_ids = [n["agent_id"] for n in notes if "agent_id" in n]
        if agent_ids:
            stopped = {a.id: a for a in (await db.execute(select(Agent).where(Agent.id.in_(agent_ids)))).scalars()
                       if a.status != "active"}  # one switched back on within the transaction keeps its manifest
            for rec in (await _unrevoked(db, AgentManifestRecord.agent_id.in_(list(stopped))) if stopped else []):
                reasons[rec.manifest_id] = reason_for(stopped[rec.agent_id].status, hooks.cause_of(db.info, rec.agent_id))
                recs.append(rec)
            hooks.forget_causes(db.info, agent_ids)  # a later change in the same session has its own cause
        replaced = {n["manifest_id"]: n["reason"] for n in notes if "manifest_id" in n}
        for manifest_id in await _stale(db, org_id, whole_org=any(n.get("content") for n in notes),
                                        agent_ids=[n["content_agent"] for n in notes if "content_agent" in n]):
            replaced.setdefault(manifest_id, "ARTIFACT_CHANGE")
        if replaced:
            for rec in await _unrevoked(db, AgentManifestRecord.manifest_id.in_(list(replaced))):
                if rec.manifest_id not in reasons:
                    reasons[rec.manifest_id] = replaced[rec.manifest_id]
                    recs.append(rec)
        if not recs:
            continue
        key = await audit_proofs.documents_key(db, org_id)
        last = (await db.execute(select(AgentManifestRevocation).where(
            AgentManifestRevocation.org_id == org_id).order_by(AgentManifestRevocation.seq.desc()).limit(1)
        )).scalar_one_or_none()
        seq, prev = (last.seq, last.record_sha256) if last else (0, None)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        kid = signer_key_id(key)
        rows = []
        for rec in recs:
            seq += 1
            row = AgentManifestRevocation(
                org_id=org_id, agent_id=rec.agent_id, manifest_id=rec.manifest_id, seq=seq,
                reason=reasons[rec.manifest_id], revoked_at=now, revoked_by=rec.payload["issuer"],
                key_fingerprint=key.fingerprint, prev_record_sha256=prev)
            fields = signed_fields(row)
            row.record_sha256 = hashlib.sha256(_canonicalize(fields)).hexdigest()
            row.signature = await _sign(key, fields)
            prev = row.record_sha256
            rows.append(row)
        db.add_all(rows)
        await db.flush()
        for row in rows:
            await append(org_id, actor_user_id, ENTITY, row.id, ACTION, {
                "seq": row.seq, "agent_id": row.agent_id, **signed_fields(row), "record_sha256": row.record_sha256,
                "prev_record_sha256": row.prev_record_sha256, "key_fingerprint": key.fingerprint,
                "signature": row.signature, "signer_key_id": kid,
            })
        done += len(rows)


async def sweep(db: AsyncSession) -> int:
    """Revoke what should be revoked and is not: the unexpired manifests of
    agents that are not active, and those a newer manifest replaced. Catches
    a status change committed without an audit record, and everything from
    before revocation existed. Commits per organization."""
    from app.services import kill_switch
    from app.services.audit_service import AuditService

    stopped = await _unrevoked(db, AgentManifestRecord.agent_id == Agent.id, Agent.status != "active")
    newer = AgentManifestRecord.__table__.alias("newer")
    replaced = await _unrevoked(db, select(newer.c.id).where(and_(
        newer.c.previous_manifest_id == AgentManifestRecord.manifest_id)).exists())
    work: Dict[int, List[tuple]] = {}
    for rec in stopped:
        work.setdefault(rec.org_id, []).append(("agent", rec.agent_id, None))
    for rec in replaced:
        successor = (await db.execute(select(AgentManifestRecord).where(
            AgentManifestRecord.previous_manifest_id == rec.manifest_id).limit(1))).scalar_one()
        reason = ("ARTIFACT_CHANGE" if successor.key_fingerprint == rec.key_fingerprint
                  and successor.content_hash != rec.content_hash else "SCHEDULED_ROTATION")
        work.setdefault(rec.org_id, []).append(("manifest", rec.manifest_id, reason))
    total = 0
    for org_id in sorted(work):  # one organization per transaction: a commit drops the others' notes
        for kind, ident, reason in work[org_id]:
            if kind == "agent":
                agent = await db.get(Agent, ident)
                if agent is not None and agent.status == "suspended" and await kill_switch.covering(db, agent):
                    hooks.note_cause(db.info, [ident], "POLICY_VIOLATION")  # stopped before this existed
                hooks.note_agent(db.info, org_id, ident)
            else:
                hooks.note_manifest(db.info, org_id, ident, reason)
        total += await AuditService(db).commit_pending(org_id)
    return total


async def sweep_stale(db: AsyncSession) -> int:
    """Revoke the manifests of active agents that no longer bind what is true
    (ARTIFACT_CHANGE): catches a change committed without an audit record,
    and one made before this check existed. Commits per organization."""
    from app.services.audit_service import AuditService

    recs = await _unrevoked(db, AgentManifestRecord.agent_id == Agent.id, Agent.status == "active")
    total = 0
    for org_id in sorted({r.org_id for r in recs}):
        hooks.note_content(db.info, org_id)
        total += await AuditService(db).commit_pending(org_id)
    return total
