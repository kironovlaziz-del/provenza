# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Revocation of Agent Manifests (app/services/manifest_revocation.py).

  GET /api/v1/agent-manifests/revocation-status?manifest_id=<UUID v7>
        no sign-in: the signed revocation record if the manifest was revoked,
        404 if not (AgenTrust spec v0.2 section 3.7). Whoever holds a manifest
        knows its id and must be able to check it; nothing else is listed.
  GET /api/v1/agent-manifests/revocations.jsonl
        the organization's revocations, one SDK record per line, for
        FileCRL / SQLiteCRL (admin, approver, auditor, compliance)
  GET /api/v1/agent-manifests/revocations
        the same with each one's path to a signed audit checkpoint, for
        tools/provenza_audit.py revocations (the same roles, or an
        audit_monitor export key for tools/provenza_audit.py watch)
"""

import json
import re

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_role
from app.api.export_keys import key_or_member
from app.core.database import get_db
from app.core.errors import api_error
from app.models.user import User, UserRole
from app.services import manifest_revocation

router = APIRouter()

_READERS = (UserRole.admin, UserRole.approver, UserRole.auditor, UserRole.compliance)
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
STATUS_LIMIT, STATUS_WINDOW = 600, 60   # per address


@router.get("/revocation-status")
async def revocation_status(request: Request, manifest_id: str = Query(..., max_length=36),
                            db: AsyncSession = Depends(get_db)):
    """The signed revocation record of this manifest, or 404 if it was not
    revoked. Signed with the organization's audit key (Ed25519), as the
    agent-manifest SDK reads it."""
    from app.core import rate_limit

    rate_limit.enforce(request, scope="manifest_status", limit=STATUS_LIMIT, window_seconds=STATUS_WINDOW)
    if not _UUID.match(manifest_id):
        raise api_error(422, "agent_manifest.bad_manifest_id")
    rec = await manifest_revocation.status(db, manifest_id)
    if rec is None:
        return JSONResponse({"detail": "agent_manifest.not_revoked"}, status_code=404)
    return rec


@router.get("/revocations.jsonl")
async def revocations_jsonl(db: AsyncSession = Depends(get_db), user: User = Depends(require_role(*_READERS))):
    rows = await manifest_revocation.listing(db, user.org_id)
    await db.commit()  # the audit key may have been created just now
    body = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)
    return Response(body, media_type="application/jsonl",
                    headers={"Content-Disposition": 'attachment; filename="agent-manifest-revocations.jsonl"'})


@router.get("/revocations")
async def revocations(db: AsyncSession = Depends(get_db),
                      org_id: int = Depends(key_or_member("audit_monitor", _READERS))):
    """Also for an audit_monitor export key: tools/provenza_audit.py watch
    checks that no revocation ever leaves the list."""
    from app.services.audit_proofs import ProofError

    try:
        out = await manifest_revocation.inventory(db, org_id)
    except ProofError as e:
        raise api_error(409, e.code)
    await db.commit()
    return out
