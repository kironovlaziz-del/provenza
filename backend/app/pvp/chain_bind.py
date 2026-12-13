# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
A delegation chain bound to its first hop (docs/agent-signing.md, "Binding a
chain to its first hop").

The hop that starts a chain is signed before the chain exists, so it names
no chain ("chain_id": null). Everything signed later in the chain - each
further hop, each action - names the chain's id. What ties that id to the
first hop is the chain.bind statement: right after the first hop, the root
agent signs, with the key that signed that hop,

    {"type": "chain.bind", "agent_id": <root>, "chain_id": <id>,
     "chain_root": <SHA-256 of the first hop's canonical payload>,
     "nonce": ..., "issued_at": ...}

and the server keeps it with the chain. A verifier then needs no word of the
server to know which hop started the chain an action names: the root agent
said so itself (tools/provenza_audit.py authority).

The SDKs send it on their own after a delegation that started a chain; they
compute chain_root themselves and refuse an answer that names another one.
A chain without the statement - started by an older SDK, or before this -
still works; its verifier says which chain its first hop started rests on
the server's word. A keyless agent's first hop is not signed: it has nothing
to bind.

Each chain is also recorded in the audit log when it starts
(delegation_chain/started, with root_sha256) and when it is bound
(delegation_chain/bound), so neither can be changed afterwards unnoticed.
"""

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_signing import canonical_bytes, verify_agent_signature
from app.core.errors import api_error
from app.models.delegation import DelegationChain, DelegationHop, DelegationNonce
from app.pvp.model import PVPChainBind, signature_of

MAX_AGE_SECONDS = 300
CLOCK_SKEW_SECONDS = 30


def root_sha256(payload: Dict[str, Any]) -> str:
    """A chain's identity: SHA-256 (hex) of its first hop's canonical payload."""
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


async def first_hop(db: AsyncSession, org_id: int, chain_id: int):
    return (await db.execute(select(DelegationHop).where(
        DelegationHop.chain_id == chain_id, DelegationHop.org_id == org_id)
        .order_by(DelegationHop.id).limit(1))).scalar_one_or_none()


async def bind(db: AsyncSession, org_id: int, b: PVPChainBind) -> DelegationChain:
    """Keep the root agent's chain.bind statement with its chain. Refused
    unless it is the root agent's, names the chain's own first hop, and is
    signed - fresh, with a nonce never used - by the key that signed that hop."""
    from app.services.audit_service import AuditService

    chain = (await db.execute(select(DelegationChain).where(
        DelegationChain.id == b.chain_id, DelegationChain.org_id == org_id))).scalar_one_or_none()
    if chain is None:
        raise api_error(status.HTTP_404_NOT_FOUND, "chain.not_found")
    if chain.root_agent_id != b.agent_id:
        raise api_error(status.HTTP_403_FORBIDDEN, "chain.not_root")
    if chain.bind_statement is not None:
        raise api_error(status.HTTP_409_CONFLICT, "chain.already_bound")
    hop = await first_hop(db, org_id, chain.id)
    if hop is None or not hop.signature or not hop.signed_payload:
        raise api_error(status.HTTP_409_CONFLICT, "chain.root_unsigned")
    # the first hop the server holds must be the one the chain started with
    if chain.root_sha256 != root_sha256(hop.signed_payload) or b.chain_root != chain.root_sha256:
        raise api_error(status.HTTP_409_CONFLICT, "chain.root_mismatch")
    statement = b.signed_payload()
    if not verify_agent_signature(statement, b.signature, b.pq_signature,
                                  hop.signer_public_key, hop.signer_pq_public_key):
        raise api_error(status.HTTP_401_UNAUTHORIZED, "chain.invalid_signature")
    age = datetime.now(timezone.utc).timestamp() - b.issued_at
    if age > MAX_AGE_SECONDS or age < -CLOCK_SKEW_SECONDS:
        raise api_error(status.HTTP_401_UNAUTHORIZED, "chain.stale_statement")
    try:
        async with db.begin_nested():   # a replay undoes only this insert
            db.add(DelegationNonce(org_id=org_id, from_agent_id=b.agent_id, nonce=b.nonce))
            await db.flush()
    except IntegrityError:
        raise api_error(status.HTTP_409_CONFLICT, "chain.replayed_statement")

    chain.bind_statement = statement
    chain.bind_signature = b.signature
    chain.bind_pq_signature = b.pq_signature if hop.signer_pq_public_key else None
    chain.bind_public_key = hop.signer_public_key
    chain.bind_pq_public_key = hop.signer_pq_public_key
    chain.bound_at = datetime.now(timezone.utc)
    await AuditService(db).log(org_id, None, "delegation_chain", chain.id, "bound",
                               {"root_sha256": chain.root_sha256, "root_agent_id": chain.root_agent_id,
                                "first_hop_id": hop.id})   # commits the statement with its record
    await db.refresh(chain)
    return chain


def proof(chain: DelegationChain):
    """The chain.bind statement as evidence (Proof of Authority): what the
    root agent signed and the keys that verified it - or None."""
    if chain.bind_statement is None:
        return None
    sig = signature_of(chain.bind_signature, chain.bind_pq_signature, chain.bind_public_key,
                       chain.bind_pq_public_key)
    return {"statement": chain.bind_statement, "signed_by": sig.model_dump(mode="json") if sig else None}
