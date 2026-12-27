# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""Compliance auto-mapping: live status, attestations, immutable reports.

A report is a frozen evaluation with who made it, for which organization and
over which AI systems. Its SHA-256 goes into the audit log as it is made, so
the report file (GET /reports/{id}/file) - the report and that record's proof -
can be checked without this server: tools/provenza_audit.py report, or
provenza-verify.html."""

import json
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.core.database import get_db
from app.core.errors import api_error
from app.models.ai_system import AISystem
from app.models.audit_log import AIAuditLog
from app.models.compliance import ComplianceAttestation, ComplianceReport
from app.models.user import User, UserRole
from app.models.organization import Organization
from app.schemas.compliance import AttestationIn, FrameworksIn, ReportIn
from app.services import audit_proofs
from app.services.audit_proofs import ProofError
from app.services.audit_service import AuditService
from app.services.compliance_catalog import BY_ID, CATALOG_VERSION, FRAMEWORKS, REQUIREMENTS
from app.services.compliance_engine import canonical_hash, canonical_text, evaluate

router = APIRouter()

REPORT_FORMAT = "provenza.compliance.report/1"


def _roles(*names):
    return [getattr(UserRole, n) for n in names if hasattr(UserRole, n)]


READ = require_role(*_roles("admin", "approver", "auditor", "compliance"))
ATTEST = require_role(*_roles("admin", "compliance"))


def _frameworks(param: Optional[str]):
    if not param:
        return None
    return [p for p in param.split(",") if p in FRAMEWORKS]


async def _chosen(db: AsyncSession, org_id: int) -> Optional[list]:
    """The frameworks the organization follows; None: all of them."""
    v = (await db.execute(select(Organization.compliance_frameworks).where(Organization.id == org_id))).scalar()
    v = [f for f in (v or []) if f in FRAMEWORKS]
    return v or None


@router.get("/frameworks")
async def get_frameworks(db: AsyncSession = Depends(get_db), current_user: User = Depends(READ)):
    chosen = await _chosen(db, current_user.org_id)
    return {"available": FRAMEWORKS, "selected": chosen or list(FRAMEWORKS)}


@router.put("/frameworks")
async def set_frameworks(data: FrameworksIn, db: AsyncSession = Depends(get_db), current_user: User = Depends(ATTEST)):
    org = (await db.execute(select(Organization).where(Organization.id == current_user.org_id))).scalar_one()
    previous = org.compliance_frameworks
    org.compliance_frameworks = None if set(data.frameworks) == set(FRAMEWORKS) else data.frameworks
    # the audit record commits the change with it
    await AuditService(db).log(current_user.org_id, current_user.id, "organization", current_user.org_id,
                               "compliance_frameworks_changed", {"from": previous, "to": data.frameworks})
    return {"available": FRAMEWORKS, "selected": data.frameworks}


@router.get("/catalog")
async def catalog(current_user: User = Depends(READ)):
    return {"version": CATALOG_VERSION, "frameworks": FRAMEWORKS, "requirements": REQUIREMENTS}


@router.get("/status")
async def status(frameworks: Optional[str] = None, db: AsyncSession = Depends(get_db),
                 current_user: User = Depends(READ)):
    return await evaluate(db, current_user.org_id, _frameworks(frameworks) or await _chosen(db, current_user.org_id))


@router.get("/systems/{system_id}")
async def system_status(system_id: int, db: AsyncSession = Depends(get_db), current_user: User = Depends(READ)):
    ok = (await db.execute(select(AISystem.id).where(AISystem.id == system_id,
                                                     AISystem.org_id == current_user.org_id))).scalar_one_or_none()
    if not ok:
        raise HTTPException(status_code=404, detail="AI system not found")
    result = await evaluate(db, current_user.org_id, await _chosen(db, current_user.org_id))
    rows = []
    for r in result["requirements"]:
        for s in r.get("systems") or []:
            if s["system_id"] == system_id:
                rows.append({k: r[k] for k in ("id", "framework", "ref", "title", "attest", "fix")} | s)
    return {"system_id": system_id, "requirements": rows}


@router.get("/attestations")
async def attestations(requirement_id: Optional[str] = None, system_id: Optional[int] = None,
                       limit: int = Query(100, ge=1, le=500),
                       db: AsyncSession = Depends(get_db), current_user: User = Depends(READ)):
    q = select(ComplianceAttestation).where(ComplianceAttestation.org_id == current_user.org_id)
    if requirement_id:
        q = q.where(ComplianceAttestation.requirement_id == requirement_id)
    if system_id is not None:
        q = q.where(ComplianceAttestation.system_id == system_id)
    rows = (await db.execute(q.order_by(ComplianceAttestation.attested_at.desc(), ComplianceAttestation.id.desc()).limit(limit))).scalars().all()
    return [{"id": a.id, "requirement_id": a.requirement_id, "system_id": a.system_id, "status": a.status,
             "note": a.note, "evidence_url": a.evidence_url, "attested_by": a.attested_by,
             "attested_at": a.attested_at, "valid_until": a.valid_until} for a in rows]


@router.post("/attestations")
async def attest(data: AttestationIn, db: AsyncSession = Depends(get_db), current_user: User = Depends(ATTEST)):
    req = BY_ID.get(data.requirement_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Unknown requirement")
    if not req["attest"]:
        raise HTTPException(status_code=409, detail="This requirement is checked automatically from Provenza data")
    if req["scope"] == "system":
        if data.system_id is None:
            raise HTTPException(status_code=422, detail="This requirement is per AI system: system_id is required")
        ok = (await db.execute(select(AISystem.id).where(AISystem.id == data.system_id,
                                                         AISystem.org_id == current_user.org_id))).scalar_one_or_none()
        if not ok:
            raise HTTPException(status_code=404, detail="AI system not found")
    elif data.system_id is not None:
        raise HTTPException(status_code=422, detail="This requirement is organization-wide: omit system_id")
    a = ComplianceAttestation(
        org_id=current_user.org_id, requirement_id=data.requirement_id, system_id=data.system_id,
        status=data.status, note=data.note, evidence_url=data.evidence_url, attested_by=current_user.id,
        valid_until=datetime.now(timezone.utc) + timedelta(days=data.valid_days) if data.valid_days else None,
    )
    db.add(a)
    await db.commit()
    await db.refresh(a)
    await AuditService(db).log(current_user.org_id, current_user.id, "compliance_attestation", a.id, "attested",
                               {"requirement_id": a.requirement_id, "system_id": a.system_id, "status": a.status,
                                "evidence_url": a.evidence_url})
    return {"id": a.id, "requirement_id": a.requirement_id, "system_id": a.system_id, "status": a.status,
            "valid_until": a.valid_until}


async def _about(db: AsyncSession, user: User, content: dict) -> dict:
    """What a reader outside the organization needs to place a report: whose
    it is, who made it, which AI systems it covers, and who the people named
    in it by number are."""
    org = (await db.execute(select(Organization).where(Organization.id == user.org_id))).scalar_one()
    systems = (await db.execute(select(AISystem).where(
        AISystem.org_id == user.org_id, AISystem.lifecycle_stage != "retired").order_by(AISystem.id))).scalars().all()
    attested = [r.get("attestation") for r in content["requirements"]]
    attested += [s.get("attestation") for r in content["requirements"] for s in r.get("systems") or []]
    ids = {user.id} | {s.owner_user_id for s in systems} | {a["attested_by"] for a in attested if a}
    people = {u.id: u.name or u.email for u in (await db.execute(select(User).where(
        User.org_id == user.org_id, User.id.in_([i for i in ids if i])))).scalars()}
    return {
        "organization": {"id": org.id, "name": org.name},
        "prepared_by": {"id": user.id, "name": people.get(user.id), "role": getattr(user.role, "value", user.role)},
        "scope": {"systems": [{
            "id": s.id, "name": s.name, "kind": s.kind, "stage": s.lifecycle_stage,
            "risk_tier": s.confirmed_risk_tier, "roles": s.ai_act_roles or [],
            "owner": people.get(s.owner_user_id) or (s.business_owner or "").strip() or None,
        } for s in systems]},
        "people": {str(k): v for k, v in people.items()},
    }


async def _report(db: AsyncSession, user: User, report_id: int) -> ComplianceReport:
    r = (await db.execute(select(ComplianceReport).where(
        ComplianceReport.id == report_id, ComplianceReport.org_id == user.org_id))).scalar_one_or_none()
    if r is None:
        raise HTTPException(status_code=404, detail="Report not found")
    return r


async def _record(db: AsyncSession, r: ComplianceReport):
    """The audit record made with the report: (id, seq), or None."""
    return (await db.execute(select(AIAuditLog.id, AIAuditLog.seq).where(
        AIAuditLog.org_id == r.org_id, AIAuditLog.entity_type == "compliance_report", AIAuditLog.entity_id == r.id,
        AIAuditLog.action == "generated").order_by(AIAuditLog.id).limit(1))).first()


@router.post("/reports")
async def create_report(data: ReportIn, db: AsyncSession = Depends(get_db), current_user: User = Depends(READ)):
    content = await evaluate(db, current_user.org_id, data.frameworks or await _chosen(db, current_user.org_id))
    content["generated_by"] = current_user.id
    content.update(await _about(db, current_user, content))
    # plain JSON (datetimes -> ISO strings) so the stored JSONB hashes the same on read-back
    content = json.loads(json.dumps(content, default=str))
    digest = canonical_hash(content)
    rep = ComplianceReport(org_id=current_user.org_id, frameworks=content["frameworks"], summary=content["summary"],
                           content=content, sha256=digest, created_by=current_user.id)
    db.add(rep)
    await db.commit()
    await db.refresh(rep)
    await AuditService(db).log(current_user.org_id, current_user.id, "compliance_report", rep.id, "generated",
                               {"frameworks": rep.frameworks, "sha256": digest})
    return {"id": rep.id, "sha256": digest, "created_at": rep.created_at}


@router.get("/reports")
async def list_reports(db: AsyncSession = Depends(get_db), current_user: User = Depends(READ)):
    rows = (await db.execute(
        select(ComplianceReport).where(ComplianceReport.org_id == current_user.org_id)
        .order_by(ComplianceReport.created_at.desc(), ComplianceReport.id.desc()).limit(100)
    )).scalars().all()
    return [{"id": r.id, "created_at": r.created_at, "created_by": r.created_by, "frameworks": r.frameworks,
             "summary": r.summary, "sha256": r.sha256} for r in rows]


@router.get("/reports/{report_id}")
async def get_report(report_id: int, db: AsyncSession = Depends(get_db), current_user: User = Depends(READ)):
    r = await _report(db, current_user, report_id)
    record = await _record(db, r)
    return {"id": r.id, "created_at": r.created_at, "created_by": r.created_by, "sha256": r.sha256,
            "integrity_ok": canonical_hash(r.content) == r.sha256, "audit_seq": record.seq if record else None,
            "content": r.content}


@router.get("/reports/{report_id}/file")
async def report_file(report_id: int, db: AsyncSession = Depends(get_db), current_user: User = Depends(READ)):
    """The report to hand over: its content, the exact text its SHA-256 is of,
    and the proof that the audit log holds that SHA-256."""
    r = await _report(db, current_user, report_id)
    text = canonical_text(r.content)
    if canonical_hash(r.content) != r.sha256:
        raise api_error(409, "compliance.report_altered")
    record = await _record(db, r)
    if record is None:
        raise api_error(409, "compliance.report_not_recorded")
    try:
        proof = await audit_proofs.inclusion_proof(db, current_user.org_id, record.id)
    except ProofError as e:
        raise api_error(409, e.code)
    return {"format": REPORT_FORMAT, "report_id": r.id, "sha256": r.sha256, "content": r.content, "canonical": text,
            "audit_proof": proof}
