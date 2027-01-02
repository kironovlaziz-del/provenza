import io
import os
import re
import zipfile

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession
from typing import Optional

from app.core import rate_limit
from app.core.config import settings
from app.core.errors import api_error
from app.core.database import get_db
from app.core.pagination import PaginationParams
from app.schemas.shadow_ai import (
    SightingPeopleOut,
    ShadowSightingCreate,
    ShadowSightingUpdate,
    ShadowSightingRegister,
    ShadowSightingOut,
)
from app.schemas.telemetry import (
    DOMAIN_EVENT_TYPE,
    LEGACY_EXTENSION_EVENT_TYPES,
    TelemetryIngestAcceptedResponse,
    TelemetryIngestRequest,
)
from app.schemas.ingestion_source import IngestionSourceCreate
from app.schemas.pagination import Page
from app.services.shadow_ai_service import ShadowAIService
from app.services.domain_catalog_service import DomainCatalogService
from app.services.ingestion_source_service import IngestionSourceService
from app.services.audit_service import AuditService
from app.services import notification_service
from app.workers.telemetry_tasks import process_telemetry_batch
from app.models.user import User, UserRole
from app.models.ingestion_source import IngestionSource
from app.api.deps import get_current_user, require_role, get_ingestion_source

router = APIRouter()


@router.post("/ingest", response_model=TelemetryIngestAcceptedResponse, status_code=202)
async def ingest_telemetry(
    request: Request,
    data: TelemetryIngestRequest,
    source: IngestionSource = Depends(get_ingestion_source),
):
    """
    Batch ingestion endpoint for external telemetry collectors (Go
    endpoint agent, browser extension). Authenticated via
    X-Ingestion-Key, not a user session - see get_ingestion_source.

    Hands the batch to a Celery worker and returns immediately: actual
    classification/sighting/incident creation happens asynchronously
    (see app/workers/telemetry_tasks.py) - the collector does not wait
    for or poll the result, so this only ever reports that the batch was
    accepted, not what came of it.
    """
    extension = source.source_type == "browser_extension"
    rate_limit.enforce(
        request, scope="ingest", extra_key=f"source-{source.id}", window_seconds=60,
        limit=settings.INGEST_EXTENSION_BATCHES_PER_MINUTE if extension else settings.INGEST_BATCHES_PER_MINUTE,
    )
    events = data.events
    if extension:
        # an old extension's secret-paste warnings: no longer received
        events = [e for e in events if e.event_type not in LEGACY_EXTENSION_EVENT_TYPES]
        # an extension's key is public: it may report domain visits, nothing else
        if any(e.event_type != DOMAIN_EVENT_TYPE for e in events):
            raise api_error(status.HTTP_403_FORBIDDEN, "ingestion.event_type_not_allowed")
    if not events:  # nothing left to process: no task for an empty batch
        return TelemetryIngestAcceptedResponse(status="accepted", received=0, task_id="")
    raw_events = [e.model_dump(mode="json") for e in events]
    if extension:
        # the user is what the organization's policy gave the browser (userEmail):
        # an address, or nothing - no other text from a public key is kept
        for e in raw_events:
            e["user_id"] = _browser_user(e.get("user_id"))
            # a public key cannot say it stands for many visits, or a log
            if isinstance(e.get("payload"), dict):
                for k in ("hits", "blocked_hits", "source"):
                    e["payload"].pop(k, None)
    task = process_telemetry_batch.delay(source.org_id, source.id, raw_events)
    return TelemetryIngestAcceptedResponse(
        status="accepted",
        received=len(events),
        task_id=task.id,
    )


@router.post("/ingest/logs")
async def ingest_logs(
    request: Request,
    db: AsyncSession = Depends(get_db),
    source: IngestionSource = Depends(get_ingestion_source),
):
    """DNS or proxy log lines from a log forwarder (a Gateway ingestion key):
    the raw text in the body, gzip allowed. The lines that reach an AI service
    become visits, exactly as an upload in the console (app/services/log_import.py)."""
    if source.source_type != "gateway":
        raise api_error(status.HTTP_403_FORBIDDEN, "ingestion.logs_need_gateway_key")
    rate_limit.enforce(request, scope="ingest-logs", extra_key=f"source-{source.id}", window_seconds=60,
                       limit=settings.LOG_INGEST_REQUESTS_PER_MINUTE)
    return await _import_logs(request, db, source.org_id, source.id, settings.LOG_INGEST_MAX_MB,
                              source.name or "gateway")


@router.post("/logs/import")
async def import_logs(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    """An administrator uploads a DNS or proxy log file (the raw file as the
    body, ?name= its file name; any of the formats in log_import.py, gzip
    allowed). Returns what
    was found; the visits are processed in the background."""
    rate_limit.enforce(request, scope="log-import", extra_key=f"user-{current_user.id}", window_seconds=60, limit=10)
    source = await IngestionSourceService(db).upload_source(current_user.org_id, current_user.id)
    name = (request.query_params.get("name") or "")[:200]  # the file's name, for the audit trail
    out = await _import_logs(request, db, current_user.org_id, source.id, settings.LOG_IMPORT_MAX_MB, "log upload")
    await AuditService(db).log(
        current_user.org_id, current_user.id, "shadow_ai_log_import", source.id, "imported",
        {"file": "".join(c for c in name if c.isprintable()), "lines": out["lines"],
         "ai_lines": out["ai_lines"], "services": out["services"]},
    )
    return out


async def _import_logs(request: Request, db: AsyncSession, org_id: int, source_id: int,
                       max_mb: int, label: str) -> dict:
    from app.services.log_import import run_import

    limit = max_mb << 20
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > limit:
        raise api_error(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "log_import.too_large")
    try:
        out = await run_import(db, org_id, source_id, request.stream(), limit, label)
    except ValueError as e:
        if str(e) == "too_large":
            raise api_error(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "log_import.too_large")
        raise api_error(status.HTTP_400_BAD_REQUEST, "log_import.unreadable")
    except (OSError, EOFError):  # a broken gzip stream
        raise api_error(status.HTTP_400_BAD_REQUEST, "log_import.unreadable")
    out["max_mb"] = max_mb
    return out


_EMAIL = re.compile(r"[a-z0-9._%+'-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+")


def _browser_user(value) -> Optional[str]:
    """A browser's user: an e-mail address (lower case), else nobody."""
    if not isinstance(value, str):
        return None
    value = value.strip().lower()
    return value if len(value) <= 254 and _EMAIL.fullmatch(value) else None


@router.get("/extension/catalog")
async def extension_catalog(
    request: Request,
    db: AsyncSession = Depends(get_db),
    source: IngestionSource = Depends(get_ingestion_source),
):
    """The AI domains a browser extension watches and which of them the
    organization blocks (browser extension 2.0+, refreshed every 15 minutes).
    Authenticated with the extension's ingestion key, like /ingest; the list
    is the organization's own catalog plus built-in hints, nothing more."""
    rate_limit.enforce(request, scope="ingest-catalog", extra_key=f"source-{source.id}", window_seconds=60,
                       limit=settings.EXTENSION_CATALOG_READS_PER_MINUTE)
    return await DomainCatalogService(db).browser_catalog(source.org_id)


@router.post("/", response_model=ShadowSightingOut)
async def create_sighting(
    data: ShadowSightingCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    service = ShadowAIService(db)
    sighting = await service.create_sighting(current_user.org_id, current_user.id, data)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "shadow_ai_sighting", sighting.id, "created",
        {"tool_name": sighting.tool_name, "detected_via": sighting.detected_via},
    )
    await notification_service.notify(
        db, current_user.org_id, "shadow_ai_reported",
        f"Unsanctioned AI usage detected: {sighting.tool_name}",
        f"Source: {sighting.detected_via}. Needs review in Shadow AI Monitor.",
        {"sighting_id": sighting.id},
    )
    return sighting


@router.get("/", response_model=Page[ShadowSightingOut])
async def list_sightings(
    status_filter: Optional[str] = None,
    pagination: PaginationParams = Depends(),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    service = ShadowAIService(db)
    items, total = await service.list_sightings(
        current_user.org_id,
        status_filter,
        skip=pagination.skip,
        limit=pagination.limit,
    )
    counts = await service.people_counts(current_user.org_id, items)
    policies = await service.policies(current_user.org_id, items)
    # who used an AI service is personal data: only reviewers and the
    # oversight roles see names; everybody sees how many
    names = _sees_people(current_user)
    out = []
    for item in items:
        row = ShadowSightingOut.model_validate(item)
        if row.id in counts:
            row.people, row.unidentified_browsers = counts[row.id]
        if row.id in policies:
            row.service, row.policy = policies[row.id].service, policies[row.id].policy_status
        if not names:
            row.user_hint = None
        out.append(row)
    return Page(items=out, total=total, skip=pagination.skip, limit=pagination.limit)


def _sees_people(user: User) -> bool:
    return user.role in (UserRole.admin.value, UserRole.approver.value, UserRole.auditor.value,
                         UserRole.compliance.value)


@router.get("/{sighting_id}/people", response_model=SightingPeopleOut)
async def sighting_people(
    sighting_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin, UserRole.approver)),
):
    """Who visited this AI service (a domain sighting), how often, and when
    last - as their browsers reported it (browser extension with userEmail)."""
    return await ShadowAIService(db).people(current_user.org_id, sighting_id)


@router.get("/summary")
async def summary(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    service = ShadowAIService(db)
    return await service.summary_counts(current_user.org_id)


@router.put("/{sighting_id}", response_model=ShadowSightingOut)
async def update_sighting(
    sighting_id: int,
    data: ShadowSightingUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin, UserRole.approver)),
):
    """Reviewers only: dismissing a sighting hides unsanctioned AI use."""
    service = ShadowAIService(db)
    sighting = await service.update_status(sighting_id, current_user.org_id, data)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "shadow_ai_sighting", sighting.id,
        data.status or "updated",
        {"notes": data.notes},
    )
    return sighting


@router.post("/{sighting_id}/register", response_model=ShadowSightingOut)
async def register_sighting(
    sighting_id: int,
    data: ShadowSightingRegister,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    service = ShadowAIService(db)
    sighting = await service.register_as_provider(sighting_id, current_user.org_id, data)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "shadow_ai_sighting", sighting.id, "registered",
        {"registered_provider_id": sighting.registered_provider_id},
    )
    return sighting


@router.post("/{sighting_id}/block", response_model=ShadowSightingOut)
async def block_service(
    sighting_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    """Close this AI service for everyone: blocked in the AI Domain Catalog,
    which browsers with the extension and the agents' direct calls follow."""
    sighting, domain = await ShadowAIService(db).block(sighting_id, current_user.org_id)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "shadow_ai_sighting", sighting.id, "blocked", {"domain": domain},
    )
    return sighting


@router.post("/{sighting_id}/unblock", response_model=ShadowSightingOut)
async def unblock_service(
    sighting_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    sighting, domain = await ShadowAIService(db).unblock(sighting_id, current_user.org_id)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "shadow_ai_sighting", sighting.id, "unblocked", {"domain": domain},
    )
    return sighting


@router.get("/extension/download")
async def download_extension(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin, mints=True)),  # issues a key
):
    """
    Packages the browser extension pre-configured with a freshly minted
    browser_extension IngestionSource for the admin's own organization -
    one click, no manual key copy-paste.

    A NEW source is created on every download rather than looking one
    up: IngestionSource deliberately never stores or re-exposes a raw
    key after creation (see ingestion_source_service.py) - "find the
    existing key" is not a thing that can exist by design, so "mint a
    fresh one for this download" is the only correct move, and it is
    scoped to current_user.org_id specifically so this can never hand
    out a key belonging to a different organization.
    """
    base_url = str(request.base_url).rstrip("/")
    api_url = f"{base_url}{settings.API_V1_STR}/shadow-ai/ingest"

    source_service = IngestionSourceService(db)
    source, raw_key = await source_service.create_source(
        current_user.org_id,
        current_user.id,
        IngestionSourceCreate(
            name=f"Browser extension ({current_user.email})",
            source_type="browser_extension",
        ),
    )
    await AuditService(db).log(
        current_user.org_id, current_user.id, "ingestion_source", source.id, "created",
        {"name": source.name, "source_type": source.source_type, "via": "extension_download"},
    )

    ext_dir = settings.EXTENSION_TEMPLATE_DIR
    if not os.path.isdir(ext_dir):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Extension template not found on this server.",
        )

    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zip_file:
        for root, _, files in os.walk(ext_dir):
            for file in files:
                if file.endswith((".zip", ".tar.gz")):
                    continue
                file_path = os.path.join(root, file)
                rel_path = os.path.relpath(file_path, ext_dir)

                if rel_path == os.path.join("background", "service-worker.js"):
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                    content = re.sub(r'apiUrl:\s*".*?"', f'apiUrl: "{api_url}"', content)
                    content = re.sub(
                        r'ingestionKey:\s*".*?"', f'ingestionKey: "{raw_key}"', content
                    )
                    zip_file.writestr(rel_path, content)
                else:
                    zip_file.write(file_path, rel_path)

    zip_buffer.seek(0)
    return StreamingResponse(
        zip_buffer,
        media_type="application/zip",
        headers={
            "Content-Disposition": 'attachment; filename="provenza-browser-extension.zip"'
        },
    )
