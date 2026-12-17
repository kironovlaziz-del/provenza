# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Kill switch (services/kill_switch.py).

    GET  /kill-switch              what is stopped now, agents by status
    GET  /kill-switch/events       history, active stops first
    POST /kill-switch/events       stop: scope agent|team|all_agents|org_traffic (admin)
    POST /kill-switch/events/{id}/lift/statement   what the session key signs to undo it (admin)
    POST /kill-switch/events/{id}/lift   undo that stop, signed (admin)
    GET  /kill-switch/events/{id}/receipt   what the stop reached, and who acknowledged it
    GET  /kill-switch/events/{id}/proof     the sealed receipt, verifiable offline
                                            (tools/provenza_audit.py stop)
    POST /kill-switch/events/{id}/checks    is it still stopped? asked with your nonce
    GET  /kill-switch/events/{id}/checks[/{check_id}[/proof]]   the answers, signed
                                            (tools/provenza_audit.py stop-check)

Organization-wide stops must repeat the scope in `confirm`, so a stray
call cannot stop the whole organization. Lifting is signed with the
administrator's session key, certified by their passkey; stopping is not.
"""

from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.core.agent_signing import content_hash
from app.core.database import get_db
from app.core.errors import api_error
from app.models.user import User, UserRole
from app.services import kill_switch, stop_receipt
from app.services.audit_service import AuditService

router = APIRouter()
_admin = require_role(UserRole.admin)
_reviewer = require_role(UserRole.admin, UserRole.approver)


class StopIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope: str = Field(pattern="^(agent|team|all_agents|org_traffic)$")
    target_id: Optional[int] = None
    reason: str = Field(min_length=3, max_length=2000)
    # organization-wide stops: the scope typed again
    confirm: Optional[str] = Field(default=None, max_length=40)
    terminate_chains: bool = True


class LiftStatementIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: Optional[str] = Field(default=None, max_length=2000)


class LiftIn(LiftStatementIn):
    # the statement from POST .../lift/statement with the session key's signature
    statement: dict
    signature: str = Field(max_length=200)


@router.get("")
async def overview(db: AsyncSession = Depends(get_db), current_user: User = Depends(_reviewer)):
    return await kill_switch.overview(db, current_user.org_id)


@router.get("/events")
async def events(limit: int = Query(100, ge=1, le=500), db: AsyncSession = Depends(get_db),
                 current_user: User = Depends(_reviewer)):
    return await kill_switch.list_events(db, current_user.org_id, limit)


@router.post("/events", status_code=201)
async def stop(data: StopIn, db: AsyncSession = Depends(get_db), current_user: User = Depends(_admin)):
    if data.scope in kill_switch.ORG_WIDE and data.confirm != data.scope:
        raise api_error(422, "kill_switch.confirm_required", scope=data.scope)
    if data.scope in ("agent", "team") and data.target_id is None:
        raise api_error(422, "kill_switch.target_required")
    event = await kill_switch.engage(db, current_user.org_id, current_user.id, data.scope, data.target_id,
                                     data.reason, terminate_chains=data.terminate_chains)
    s = event.stopped or {}
    await AuditService(db).log(current_user.org_id, current_user.id, "kill_switch", event.id, "engaged", {
        "scope": event.scope, "target_id": data.target_id, "target_name": event.target_name, "reason": event.reason,
        "agents": [a["id"] for a in s.get("agents") or []], "chains": s.get("chains") or [],
    })  # commits the stop with its record
    # no point to wait for (none, or none with a key): the receipt now
    await stop_receipt.finalize(db, event.id, only_if_complete=True)
    await kill_switch.notify(db, event, lifted=False)
    return kill_switch.event_out(event, {current_user.id: current_user.email})


@router.post("/events/{event_id}/lift/statement")
async def lift_statement(event_id: int, data: LiftStatementIn, db: AsyncSession = Depends(get_db),
                         current_user: User = Depends(_admin)):
    """What the person's session key signs to lift the stop."""
    return {"statement": await kill_switch.lift_statement(db, current_user, event_id, data.reason)}


@router.post("/events/{event_id}/lift")
async def lift(event_id: int, data: LiftIn, db: AsyncSession = Depends(get_db),
               current_user: User = Depends(_admin)):
    """Undo the stop, signed: the statement names this stop and the reason."""
    event = await kill_switch.lift_signed(db, current_user, event_id, data.reason, data.statement, data.signature)
    r = event.lift_result or {}
    await AuditService(db).log(current_user.org_id, current_user.id, "kill_switch", event.id, "lifted", {
        "scope": event.scope, "reason": event.lift_reason,
        "statement_sha256": content_hash(event.lift_proof["statement"]),
        "restored": [a["id"] for a in r.get("restored") or []],
        "kept": [a["id"] for a in r.get("kept") or []],
        "skipped": [a["id"] for a in r.get("skipped") or []],
    })
    await kill_switch.notify(db, event, lifted=True)
    users = await kill_switch.emails(db, [event.created_by, event.lifted_by])
    return kill_switch.event_out(event, users)


@router.get("/events/{event_id}/receipt")
async def receipt(event_id: int, db: AsyncSession = Depends(get_db), current_user: User = Depends(_reviewer)):
    """The stop's receipt once made (null before, and for stops made before
    receipts), and each enforcement point it waits for or heard from."""
    event = await kill_switch.get_event(db, current_user.org_id, event_id)
    return {"stop_id": event.id, "receipt": event.receipt, "audit_id": event.receipt_audit_id,
            "due_at": stop_receipt._iso(event.receipt_due_at),
            "acknowledgements": [stop_receipt.ack_out(a) for a in await stop_receipt.acks_of(db, event.id)]}


@router.get("/events/{event_id}/proof")
async def proof(event_id: int, db: AsyncSession = Depends(get_db), current_user: User = Depends(_reviewer)):
    """The receipt as sealed in the audit log, with its path to a signed
    checkpoint, and the signed policy release whose manifest lists the
    points' keys: tools/provenza_audit.py stop checks it without this
    server. 409 until the receipt is made and a checkpoint covers it."""
    from app.services.audit_proofs import ProofError

    event = await kill_switch.get_event(db, current_user.org_id, event_id)
    if event.receipt is None or event.receipt_audit_id is None:
        raise api_error(409, "kill_switch.receipt_not_made")
    try:
        return await stop_receipt.receipt_proof(db, current_user.org_id, event)
    except ProofError as e:
        raise api_error(409, f"kill_switch.receipt_{e.code}")


class CheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    # base64url of 16-64 random bytes the asker made: the answers must name it
    nonce: str = Field(min_length=22, max_length=86)


@router.post("/events/{event_id}/checks", status_code=201)
async def ask(event_id: int, data: CheckIn, db: AsyncSession = Depends(get_db),
              current_user: User = Depends(_reviewer)):
    """Is it still stopped? Every point the stop reached that has a key is
    asked, with your nonce, and answers signed within CHECK_SECONDS."""
    try:
        check = await stop_receipt.ask(db, current_user.org_id, current_user.id, event_id, data.nonce)
    except stop_receipt.AckError as e:
        raise api_error(e.status, e.code)
    return stop_receipt.check_out(check)


@router.get("/events/{event_id}/checks")
async def checks(event_id: int, db: AsyncSession = Depends(get_db), current_user: User = Depends(_reviewer)):
    await kill_switch.get_event(db, current_user.org_id, event_id)
    return [stop_receipt.check_out(c) for c in await stop_receipt.checks_of(db, event_id)]


@router.get("/events/{event_id}/checks/{check_id}")
async def check(event_id: int, check_id: int, db: AsyncSession = Depends(get_db),
                current_user: User = Depends(_reviewer)):
    try:
        c = await stop_receipt.get_check(db, current_user.org_id, event_id, check_id)
    except stop_receipt.AckError as e:
        raise api_error(e.status, e.code)
    return stop_receipt.check_out(c)


@router.get("/events/{event_id}/checks/{check_id}/proof")
async def check_proof(event_id: int, check_id: int, db: AsyncSession = Depends(get_db),
                      current_user: User = Depends(_reviewer)):
    """The answers, signed over your nonce, with the signed release that lists
    the points' keys (and the audit proof once a checkpoint covers it):
    tools/provenza_audit.py stop-check checks it without this server."""
    try:
        c = await stop_receipt.get_check(db, current_user.org_id, event_id, check_id)
        return await stop_receipt.check_proof(db, current_user.org_id, c)
    except stop_receipt.AckError as e:
        raise api_error(e.status, e.code)
