# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Stop receipts (docs/kill-switch.md, "The stop receipt"): a stop says what it
reached, and the points that enforce it say so themselves. And "is it still
stopped?" (docs/kill-switch.md, "Checking that a stop still holds"): asked
with the asker's own nonce, answered by the same points, signed.

When a stop is engaged (services/kill_switch.py) it notes the enforcement
points of the organization it must reach - every egress proxy, and every
egress sensor when the stop covers a workload - with the key each has then
(stop_acknowledgements). Each point learns of the stop (a sensor in its
policy, a proxy at GET /egress-proxy/stops), holds it, and answers with a
statement signed by its own Ed25519 key, generated on its host:

    {"type": "provenza.stop.ack", "v": 1, "org_id", "stop_id",
     "point": "egress_sensor" | "egress_proxy", "point_id",
     "acknowledged_at": <unix seconds, the point's clock>,
     "holds": {...what it does about the stop...}}

The receipt is made when every point answered, or ACK_SECONDS after the
stop, whichever comes first, and sealed in the audit log as a
"stop_receipt" record: who stopped what and when, what the server did
(agents suspended, chains terminated, calls waiting for a person closed,
approvals not yet used voided) and, per point, its signed acknowledgement or
"not_reached" / "no_key". An answer after the receipt is recorded on its own
("stop_acknowledged_late").

The keys are anchored outside the server by the signed policy: its manifest
lists each proxy's and sensor's key fingerprint, so a verifier
(tools/provenza_audit.py stop) checks an acknowledgement against a key the
administrators signed for, not one the server merely says it registered.

What the server does itself - the gateways and the SDK checks refuse a
stopped agent from the moment of the stop - is in the receipt as the
server's own record: those points have no key of their own.
"""

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.agent_signing import content_hash, key_fingerprint, verify_payload
from app.models.kill_switch import KillSwitchEvent, StopAcknowledgement, StopCheck

log = logging.getLogger(__name__)

ACK_SECONDS = 60
ACK_TYPE = "provenza.stop.ack"
RECEIPT_TYPE = "provenza.stop.receipt"
PROOF_FORMAT = "provenza.stop.proof/1"
# "is it still stopped?" (stop checks)
CHECK_SECONDS = 30
ATTEST_TYPE = "provenza.stop.attestation"
CHECK_TYPE = "provenza.stop.check"
CHECK_FORMAT = "provenza.stop.check/1"
NONCE = re.compile(r"^[A-Za-z0-9_-]{22,86}$")    # base64url of 16 to 64 random bytes
V = 1
POINTS = ("egress_sensor", "egress_proxy")
# an acknowledgement lists the workloads a sensor holds: a few hundred fit
MAX_ACK_BYTES = 64 * 1024
# how far a point's clock may run ahead of the server's
CLOCK_SKEW = timedelta(minutes=5)


class AckError(Exception):
    def __init__(self, code: str, status: int = 422):
        super().__init__(code)
        self.code, self.status = code, status


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: Optional[datetime]) -> Optional[str]:
    dt = _aware(dt)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ") if dt else None


# ------------------------------------------------------------------ engaging

async def _workloads_covered(db: AsyncSession, org_id: int, scope: str, agent_ids: Iterable[int]) -> List[int]:
    from app.models.egress_sensor import EgressWorkload

    q = select(EgressWorkload.id).where(EgressWorkload.org_id == org_id, EgressWorkload.enabled.is_(True),
                                        EgressWorkload.deleted_at.is_(None))
    if scope != "org_traffic":   # org_traffic cuts every workload's network, an agent's or not
        ids = list(agent_ids)
        if not ids:
            return []
        q = q.where(EgressWorkload.agent_id.in_(ids))
    return sorted((await db.execute(q)).scalars())


async def close_approvals(db: AsyncSession, org_id: int, agent_ids: List[int]) -> Dict[str, List[int]]:
    """A stop closes what waits on a person for the agents it covers: their
    calls pending approval are denied (an "expired" decision, as when the
    approval window closes), and approvals given but not used yet are void -
    app/pvp/approvals.py redeems no approval decided before the agent's last
    stop. Lifting the stop gives none of them back: the agent asks again."""
    from app.models.agent_action import AgentAction
    from app.models.approval import AgentActionApproval
    from app.pvp.approvals import REDEEM_MINUTES

    if not agent_ids:
        return {"closed": [], "voided": []}
    pending = list((await db.execute(select(AgentAction).where(
        AgentAction.org_id == org_id, AgentAction.agent_id.in_(agent_ids),
        AgentAction.policy_check_result == "pending_approval").order_by(AgentAction.id).with_for_update())).scalars())
    for action in pending:
        action.policy_check_result = "denied"
        action.reason = (action.reason or "") + " | agent stopped"
        db.add(AgentActionApproval(org_id=org_id, action_id=action.id, decision="expired",
                                   input_sha256=content_hash(action.input_data or {}), reason="agent stopped"))
    since = _now() - timedelta(minutes=REDEEM_MINUTES)
    voided = list((await db.execute(
        select(AgentActionApproval.id).join(AgentAction, AgentAction.id == AgentActionApproval.action_id)
        .where(AgentActionApproval.org_id == org_id, AgentActionApproval.decision == "approved",
               AgentActionApproval.redeemed_at.is_(None), AgentActionApproval.decided_at >= since,
               AgentAction.agent_id.in_(agent_ids)).order_by(AgentActionApproval.id))).scalars())
    return {"closed": [a.id for a in pending], "voided": voided}


async def expect(db: AsyncSession, event: KillSwitchEvent, covered_agents: List[int]) -> None:
    """Note what the stop must reach, at the moment it is engaged (flushed,
    not committed: the caller's audit record commits it)."""
    from app.models.egress_proxy import EgressProxy
    from app.models.egress_sensor import EgressSensor

    org_id = event.org_id
    stopped = dict(event.stopped or {})
    stopped["covered"] = {"agents": sorted(set(covered_agents)),
                          "workloads": await _workloads_covered(db, org_id, event.scope, covered_agents)}
    event.stopped = stopped
    event.receipt_due_at = _aware(event.created_at or _now()) + timedelta(seconds=ACK_SECONDS)
    points: List[tuple] = [("egress_proxy", p) for p in (await db.execute(
        select(EgressProxy).where(EgressProxy.org_id == org_id, EgressProxy.enabled.is_(True),
                                  EgressProxy.revoked_at.is_(None)).order_by(EgressProxy.id))).scalars()]
    if stopped["covered"]["workloads"]:
        points += [("egress_sensor", s) for s in (await db.execute(
            select(EgressSensor).where(EgressSensor.org_id == org_id, EgressSensor.enabled.is_(True),
                                       EgressSensor.revoked_at.is_(None)).order_by(EgressSensor.id))).scalars()]
    for kind, p in points:
        db.add(StopAcknowledgement(
            org_id=org_id, event_id=event.id, point=kind, point_id=p.id, point_name=p.name,
            status="expected" if p.public_key else "no_key", public_key=p.public_key,
            key_fingerprint=key_fingerprint(p.public_key) if p.public_key else None))
    await db.flush()


# ------------------------------------------------------------------ what each point is told

async def stops_for(db: AsyncSession, org_id: int) -> List[KillSwitchEvent]:
    """Active stops that ask for acknowledgements (made since receipts)."""
    return list((await db.execute(select(KillSwitchEvent).where(
        KillSwitchEvent.org_id == org_id, KillSwitchEvent.lifted_at.is_(None),
        KillSwitchEvent.receipt_due_at.is_not(None)).order_by(KillSwitchEvent.id))).scalars())


def sensor_stops(events: List[KillSwitchEvent], checks: Optional[Dict[int, Dict[str, Any]]] = None
                 ) -> List[Dict[str, Any]]:
    """For a sensor's policy: each stop, the workloads it covers, and the open
    check of it ("is it still stopped?"), if any."""
    checks = checks or {}
    return [{"id": e.id, "workloads": list(((e.stopped or {}).get("covered") or {}).get("workloads") or []),
             **({"check": checks[e.id]} if e.id in checks else {})}
            for e in events if ((e.stopped or {}).get("covered") or {}).get("workloads")]


def proxy_stops(events: List[KillSwitchEvent], checks: Optional[Dict[int, Dict[str, Any]]] = None
                ) -> List[Dict[str, Any]]:
    """For a proxy: each stop, and whom it refuses - every request, or the
    requests of these agents (those it covered, and any added since) - and
    the open check of it, if any."""
    from app.services.kill_switch import ORG_WIDE

    checks = checks or {}
    out = []
    for e in events:
        s = e.stopped or {}
        extra = {"check": checks[e.id]} if e.id in checks else {}
        if e.scope in ORG_WIDE:
            out.append({"id": e.id, "scope": e.scope, "all": True, "agents": [], **extra})
        else:
            ids = set((s.get("covered") or {}).get("agents") or []) | {a["id"] for a in s.get("agents") or []}
            out.append({"id": e.id, "scope": e.scope, "all": False, "agents": sorted(ids), **extra})
    return out


async def open_checks(db: AsyncSession, event_ids: List[int]) -> Dict[int, Dict[str, Any]]:
    """The check of each stop that is still waiting for answers: {event_id: {"id", "nonce"}}."""
    if not event_ids:
        return {}
    rows = (await db.execute(select(StopCheck).where(
        StopCheck.event_id.in_(event_ids), StopCheck.result.is_(None)).order_by(StopCheck.id))).scalars()
    return {c.event_id: {"id": c.id, "nonce": c.nonce} for c in rows}


async def sensor_stops_for(db: AsyncSession, org_id: int) -> List[Dict[str, Any]]:
    events = await stops_for(db, org_id)
    return sensor_stops(events, await open_checks(db, [e.id for e in events]))


async def proxy_stops_for(db: AsyncSession, org_id: int) -> List[Dict[str, Any]]:
    events = await stops_for(db, org_id)
    return proxy_stops(events, await open_checks(db, [e.id for e in events]))


def stops_etag(stops: List[Dict[str, Any]]) -> str:
    return content_hash({"stops": stops})[:16]


# ------------------------------------------------------------------ acknowledgements

def _check_statement(st: Any, org_id: int, point: str, point_id: int) -> int:
    if not isinstance(st, dict):
        raise AckError("stop_ack.bad_statement")
    want = {"type": ACK_TYPE, "v": V, "org_id": org_id, "point": point, "point_id": point_id}
    for k, v in want.items():
        if st.get(k) != v or type(st.get(k)) is not type(v):
            raise AckError(f"stop_ack.bad_{k}")
    if set(st) - {"type", "v", "org_id", "stop_id", "point", "point_id", "acknowledged_at", "holds"}:
        raise AckError("stop_ack.unknown_field")
    stop_id, at = st.get("stop_id"), st.get("acknowledged_at")
    if not isinstance(stop_id, int) or isinstance(stop_id, bool) or stop_id <= 0:
        raise AckError("stop_ack.bad_stop_id")
    if not isinstance(at, int) or isinstance(at, bool) or at <= 0:
        raise AckError("stop_ack.bad_acknowledged_at")
    if not isinstance(st.get("holds"), dict):
        raise AckError("stop_ack.bad_holds")
    from app.core.agent_signing import canonical_bytes

    if len(canonical_bytes(st)) > MAX_ACK_BYTES:
        raise AckError("stop_ack.too_large", 413)
    return stop_id


async def acknowledge(db: AsyncSession, point: str, row_of_point: Any, statement: Any,
                      signature: str) -> Dict[str, Any]:
    """A point's signed acknowledgement of a stop. Returns {"status"}.
    Commits (and, for the last expected point, makes the receipt)."""
    from app.services.audit_service import AuditService

    org_id, point_id = row_of_point.org_id, row_of_point.id
    stop_id = _check_statement(statement, org_id, point, point_id)
    event = (await db.execute(select(KillSwitchEvent).where(
        KillSwitchEvent.id == stop_id, KillSwitchEvent.org_id == org_id).with_for_update())).scalar_one_or_none()
    if event is None or event.receipt_due_at is None:
        raise AckError("stop_ack.unknown_stop", 404)
    ack = (await db.execute(select(StopAcknowledgement).where(
        StopAcknowledgement.event_id == event.id, StopAcknowledgement.point == point,
        StopAcknowledgement.point_id == point_id).with_for_update())).scalar_one_or_none()
    if ack is None:
        raise AckError("stop_ack.not_expected", 409)
    if ack.status in ("acknowledged", "late"):
        await db.commit()
        return {"status": ack.status}
    key = ack.public_key or row_of_point.public_key   # a key registered after the stop counts too
    if not key or not verify_payload(statement, signature, key):
        raise AckError("stop_ack.bad_signature")
    if statement["acknowledged_at"] > int((_now() + CLOCK_SKEW).timestamp()):
        raise AckError("stop_ack.from_the_future")
    late = event.receipt is not None
    ack.status = "late" if late else "acknowledged"
    ack.public_key, ack.key_fingerprint = key, key_fingerprint(key)
    ack.statement, ack.signature, ack.received_at = statement, signature, _now()
    await db.flush()
    if late:
        await AuditService(db).log(org_id, None, point, point_id, "stop_acknowledged_late", {
            "stop_id": event.id, "statement": statement, "signature": signature, "public_key": key,
            "key_fingerprint": ack.key_fingerprint})
        return {"status": "late"}
    await db.commit()
    await finalize(db, event.id, only_if_complete=True)
    return {"status": "acknowledged"}


# ------------------------------------------------------------------ the receipt

def _approvals(event: KillSwitchEvent) -> Dict[str, List[int]]:
    s = event.stopped or {}
    return {"closed": list(s.get("approvals_closed") or []), "voided": list(s.get("approvals_voided") or [])}


async def build(db: AsyncSession, event: KillSwitchEvent, acks: List[StopAcknowledgement]) -> Dict[str, Any]:
    from app.pvp.signed_policy import current_release

    s = event.stopped or {}
    release = await current_release(db, event.org_id)
    points = []
    for a in sorted(acks, key=lambda a: (a.point, a.point_id)):
        p: Dict[str, Any] = {"point": a.point, "point_id": a.point_id, "name": a.point_name,
                             "key_fingerprint": a.key_fingerprint}
        if a.status == "acknowledged":
            p.update(result="acknowledged", statement=a.statement, signature=a.signature, public_key=a.public_key,
                     received_at=_iso(a.received_at))
        else:
            p["result"] = "no_key" if a.status == "no_key" else "not_reached"
        points.append(p)
    approvals = _approvals(event)
    return {
        "type": RECEIPT_TYPE, "v": V, "org_id": event.org_id, "stop_id": event.id, "scope": event.scope,
        "target": {"agent_id": event.agent_id, "team_id": event.team_id, "name": event.target_name},
        "reason": event.reason, "engaged_by": event.created_by, "engaged_at": _iso(event.created_at),
        "ack_seconds": ACK_SECONDS, "made_at": _iso(_now()),
        # what the server itself did at the stop: its gateways and the SDK
        # checks refuse these agents from then on (no key of their own)
        "server": {"agents_suspended": [a["id"] for a in s.get("agents") or []],
                   "agents_covered": list((s.get("covered") or {}).get("agents") or []),
                   "workloads_covered": list((s.get("covered") or {}).get("workloads") or []),
                   "chains_terminated": list(s.get("chains") or []),
                   "approvals_closed": approvals["closed"], "approvals_voided": approvals["voided"]},
        # the signed policy in force when the receipt was made: its manifest
        # lists the keys the points below must have signed with
        "policy_release": ({"number": release.number, "id": release.id,
                            "manifest_sha256": release.manifest_sha256} if release is not None else None),
        "points": points,
    }


async def finalize(db: AsyncSession, event_id: int, only_if_complete: bool = False) -> Optional[KillSwitchEvent]:
    """Make and seal the receipt, once: when every point answered, or when
    it is due. Commits."""
    from app.services.audit_service import AuditService

    event = (await db.execute(select(KillSwitchEvent).where(KillSwitchEvent.id == event_id)
                              .with_for_update())).scalar_one_or_none()
    if event is None or event.receipt is not None or event.receipt_due_at is None:
        await db.commit()
        return event
    acks = list((await db.execute(select(StopAcknowledgement).where(
        StopAcknowledgement.event_id == event.id).with_for_update())).scalars())
    waiting = any(a.status == "expected" for a in acks)
    if waiting and (only_if_complete or _aware(event.receipt_due_at) > _now()):
        await db.commit()
        return event
    receipt = await build(db, event, acks)
    event.receipt = receipt
    entry = await AuditService(db).log(event.org_id, None, "kill_switch", event.id, "stop_receipt", receipt)
    event.receipt_audit_id = entry.id
    await db.commit()
    return event


async def finalize_due(db: AsyncSession) -> int:
    """The receipts that are due, or whose points have all answered (the beat
    task, every few seconds)."""
    from sqlalchemy import exists, or_

    waiting = exists().where(StopAcknowledgement.event_id == KillSwitchEvent.id,
                             StopAcknowledgement.status == "expected")
    ids = list((await db.execute(select(KillSwitchEvent.id).where(
        KillSwitchEvent.receipt.is_(None), KillSwitchEvent.receipt_due_at.is_not(None),
        or_(KillSwitchEvent.receipt_due_at <= _now(), ~waiting)).order_by(KillSwitchEvent.id))).scalars())
    await db.commit()
    done = 0
    for event_id in ids:
        try:
            event = await finalize(db, event_id)
            done += int(event is not None and event.receipt is not None)
        except Exception:  # noqa: BLE001 - one stop's receipt never holds back another's
            await db.rollback()
            log.exception("stop receipt of event %s failed; retried at the next run", event_id)
    return done + await finalize_checks_due(db)


# ------------------------------------------------------------------ reading

async def acks_of(db: AsyncSession, event_id: int) -> List[StopAcknowledgement]:
    return list((await db.execute(select(StopAcknowledgement).where(
        StopAcknowledgement.event_id == event_id).order_by(StopAcknowledgement.point,
                                                           StopAcknowledgement.point_id))).scalars())


def ack_out(a: StopAcknowledgement) -> Dict[str, Any]:
    return {"point": a.point, "point_id": a.point_id, "name": a.point_name, "status": a.status,
            "key_fingerprint": a.key_fingerprint, "received_at": _iso(a.received_at),
            "acknowledged_at": (a.statement or {}).get("acknowledged_at"), "holds": (a.statement or {}).get("holds")}


# ------------------------------------------------------------------ proofs

async def receipt_proof(db: AsyncSession, org_id: int, event: KillSwitchEvent) -> Dict[str, Any]:
    """The receipt as sealed, with its audit proof and the signed release that
    lists the points' keys (tools/provenza_audit.py stop). Raises
    audit_proofs.ProofError until a checkpoint covers it."""
    from app.services import audit_proofs
    from app.services import policy_release as pr

    if event.receipt is None or event.receipt_audit_id is None:
        raise audit_proofs.ProofError("receipt_not_made", "the stop's receipt is not made yet")
    record = await audit_proofs.inclusion_proof(db, org_id, event.receipt_audit_id)
    rel = (event.receipt or {}).get("policy_release")
    return {"format": PROOF_FORMAT, "record": record,
            "release": await pr.document(db, org_id, rel["id"]) if rel else None}


# ------------------------------------------------------------------ "is it still stopped?"

def _point_key(point: str, point_id: int) -> str:
    return f"{point}:{point_id}"


async def ask(db: AsyncSession, org_id: int, user_id: Optional[int], event_id: int, nonce: str) -> StopCheck:
    """Ask every point the stop reached (and that has a key) whether it still
    holds it, naming the asker's nonce. Commits."""
    if not isinstance(nonce, str) or not NONCE.match(nonce):
        raise AckError("stop_check.bad_nonce")
    event = (await db.execute(select(KillSwitchEvent).where(
        KillSwitchEvent.id == event_id, KillSwitchEvent.org_id == org_id).with_for_update())).scalar_one_or_none()
    if event is None:
        raise AckError("kill_switch.not_found", 404)
    if event.receipt_due_at is None:
        raise AckError("stop_check.no_receipts", 409)      # a stop made before receipts
    if event.lifted_at is not None:
        raise AckError("stop_check.lifted", 409)
    if (await db.execute(select(StopCheck.id).where(StopCheck.event_id == event.id,
                                                    StopCheck.result.is_(None)))).first() is not None:
        raise AckError("stop_check.open", 409)
    if (await db.execute(select(StopCheck.id).where(StopCheck.event_id == event.id,
                                                    StopCheck.nonce == nonce))).first() is not None:
        raise AckError("stop_check.nonce_used", 409)
    expected = [{"point": a.point, "point_id": a.point_id, "name": a.point_name, "public_key": a.public_key,
                 "key_fingerprint": a.key_fingerprint}
                for a in await acks_of(db, event.id) if a.public_key]
    if not expected:
        raise AckError("stop_check.nothing_to_ask", 409)
    now = _now()
    check = StopCheck(org_id=org_id, event_id=event.id, nonce=nonce, requested_by=user_id, created_at=now,
                      due_at=now + timedelta(seconds=CHECK_SECONDS), expected=expected, answers={})
    db.add(check)
    await db.commit()
    await db.refresh(check)
    return check


def _check_attestation(st: Any, org_id: int, point: str, point_id: int) -> tuple:
    if not isinstance(st, dict):
        raise AckError("stop_check.bad_statement")
    want = {"type": ATTEST_TYPE, "v": V, "org_id": org_id, "point": point, "point_id": point_id}
    for k, v in want.items():
        if st.get(k) != v or type(st.get(k)) is not type(v):
            raise AckError(f"stop_check.bad_{k}")
    if set(st) - {"type", "v", "org_id", "stop_id", "check_id", "nonce", "point", "point_id", "attested_at",
                  "holds"}:
        raise AckError("stop_check.unknown_field")
    for k in ("stop_id", "check_id", "attested_at"):
        if not isinstance(st.get(k), int) or isinstance(st.get(k), bool) or st[k] <= 0:
            raise AckError(f"stop_check.bad_{k}")
    if not isinstance(st.get("nonce"), str) or not isinstance(st.get("holds"), dict):
        raise AckError("stop_check.bad_statement")
    from app.core.agent_signing import canonical_bytes

    if len(canonical_bytes(st)) > MAX_ACK_BYTES:
        raise AckError("stop_check.too_large", 413)
    return st["stop_id"], st["check_id"]


async def attest(db: AsyncSession, point: str, row_of_point: Any, statement: Any, signature: str) -> Dict[str, Any]:
    """A point's signed answer to an open check. Commits (and, for the last
    expected point, makes the result)."""
    org_id, point_id = row_of_point.org_id, row_of_point.id
    stop_id, check_id = _check_attestation(statement, org_id, point, point_id)
    check = (await db.execute(select(StopCheck).where(
        StopCheck.id == check_id, StopCheck.org_id == org_id).with_for_update())).scalar_one_or_none()
    if check is None or check.event_id != stop_id:
        raise AckError("stop_check.unknown_check", 404)
    if check.nonce != statement["nonce"]:
        raise AckError("stop_check.wrong_nonce")
    if check.result is not None:
        raise AckError("stop_check.closed", 409)
    key = _point_key(point, point_id)
    mine = next((e for e in check.expected or [] if _point_key(e["point"], e["point_id"]) == key), None)
    if mine is None:
        raise AckError("stop_check.not_expected", 409)
    answers = dict(check.answers or {})
    if key in answers:
        await db.commit()
        return {"status": "answered"}
    if not verify_payload(statement, signature, mine["public_key"]):
        raise AckError("stop_check.bad_signature")
    if statement["attested_at"] > int((_now() + CLOCK_SKEW).timestamp()):
        raise AckError("stop_check.from_the_future")
    answers[key] = {"statement": statement, "signature": signature, "received_at": _iso(_now())}
    check.answers = answers
    await db.commit()
    if len(answers) >= len(check.expected or []):
        await finalize_check(db, check.id)
    return {"status": "answered"}


async def build_check(db: AsyncSession, check: StopCheck) -> Dict[str, Any]:
    from app.pvp.signed_policy import current_release

    release = await current_release(db, check.org_id)
    answers = check.answers or {}
    points = []
    for e in sorted(check.expected or [], key=lambda e: (e["point"], e["point_id"])):
        p = {"point": e["point"], "point_id": e["point_id"], "name": e.get("name"),
             "key_fingerprint": e.get("key_fingerprint")}
        a = answers.get(_point_key(e["point"], e["point_id"]))
        if a:
            p.update(result="answered", statement=a["statement"], signature=a["signature"],
                     public_key=e["public_key"], received_at=a.get("received_at"))
        else:
            p["result"] = "no_answer"     # never "still stopped"
        points.append(p)
    return {"type": CHECK_TYPE, "v": V, "org_id": check.org_id, "stop_id": check.event_id, "check_id": check.id,
            "nonce": check.nonce, "requested_by": check.requested_by, "requested_at": _iso(check.created_at),
            "check_seconds": CHECK_SECONDS, "made_at": _iso(_now()),
            "policy_release": ({"number": release.number, "id": release.id,
                                "manifest_sha256": release.manifest_sha256} if release is not None else None),
            "points": points}


async def finalize_check(db: AsyncSession, check_id: int) -> Optional[StopCheck]:
    """Make and seal the check's result, once: when every point answered, or
    when it is due. Commits."""
    from app.services.audit_service import AuditService

    check = (await db.execute(select(StopCheck).where(StopCheck.id == check_id).with_for_update())
             ).scalar_one_or_none()
    if check is None or check.result is not None:
        await db.commit()
        return check
    if len(check.answers or {}) < len(check.expected or []) and _aware(check.due_at) > _now():
        await db.commit()
        return check
    result = await build_check(db, check)
    check.result = result
    entry = await AuditService(db).log(check.org_id, check.requested_by, "kill_switch", check.event_id,
                                       "stop_checked", result)
    check.result_audit_id = entry.id
    await db.commit()
    return check


async def finalize_checks_due(db: AsyncSession) -> int:
    ids = list((await db.execute(select(StopCheck.id).where(
        StopCheck.result.is_(None), StopCheck.due_at <= _now()).order_by(StopCheck.id))).scalars())
    await db.commit()
    done = 0
    for check_id in ids:
        try:
            c = await finalize_check(db, check_id)
            done += int(c is not None and c.result is not None)
        except Exception:  # noqa: BLE001 - one check never holds back another
            await db.rollback()
            log.exception("stop check %s failed; retried at the next run", check_id)
    return done


async def get_check(db: AsyncSession, org_id: int, event_id: int, check_id: int) -> StopCheck:
    check = (await db.execute(select(StopCheck).where(
        StopCheck.id == check_id, StopCheck.org_id == org_id, StopCheck.event_id == event_id))).scalar_one_or_none()
    if check is None:
        raise AckError("stop_check.not_found", 404)
    return check


def check_out(c: StopCheck) -> Dict[str, Any]:
    answers = c.answers or {}
    return {"id": c.id, "stop_id": c.event_id, "nonce": c.nonce, "requested_by": c.requested_by,
            "requested_at": _iso(c.created_at), "due_at": _iso(c.due_at), "result": c.result,
            "audit_id": c.result_audit_id,
            "points": [{"point": e["point"], "point_id": e["point_id"], "name": e.get("name"),
                        "key_fingerprint": e.get("key_fingerprint"),
                        "answered": _point_key(e["point"], e["point_id"]) in answers,
                        "holds": ((answers.get(_point_key(e["point"], e["point_id"])) or {}).get("statement") or {})
                        .get("holds")}
                       for e in c.expected or []]}


async def checks_of(db: AsyncSession, event_id: int) -> List[StopCheck]:
    return list((await db.execute(select(StopCheck).where(StopCheck.event_id == event_id)
                                  .order_by(StopCheck.id.desc()))).scalars())


async def check_proof(db: AsyncSession, org_id: int, check: StopCheck) -> Dict[str, Any]:
    """The check's result with the signed release that lists the points' keys,
    and - once a checkpoint covers it - its audit proof. The answers are
    signed over the asker's nonce, so they prove freshness without the log;
    the record proves when it was sealed (tools/provenza_audit.py stop-check)."""
    from app.services import audit_proofs
    from app.services import policy_release as pr

    if check.result is None:
        raise AckError("stop_check.not_made", 409)
    record = None
    if check.result_audit_id is not None:
        try:
            record = await audit_proofs.inclusion_proof(db, org_id, check.result_audit_id)
        except audit_proofs.ProofError:
            record = None       # not in a checkpoint yet: the answers still verify
    rel = check.result.get("policy_release")
    return {"format": CHECK_FORMAT, "result": check.result, "record": record,
            "release": await pr.document(db, org_id, rel["id"]) if rel else None}
