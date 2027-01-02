from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import or_, select, func
from fastapi import HTTPException, status
from typing import Callable, Dict, List, Optional, Tuple
import re
from app.core.errors import api_error
from datetime import datetime, timezone
from app.models.shadow_ai_sighting import ShadowAISighting
from app.models.ai_provider import AIProvider
from app.schemas.shadow_ai import (
    ShadowSightingCreate,
    ShadowSightingUpdate,
    ShadowSightingRegister,
)
from app.services.domain_catalog_service import DomainCatalogService, DomainMatch

OPEN_STATUSES = ("new", "reviewing", "confirmed_shadow")
# hosts of one service kept on its sighting (chat.example.com, www.example.com, ...)
MAX_HOSTS = 50
_HOST = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")


class ShadowAIService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.catalog = DomainCatalogService(db)

    async def create_sighting(
        self, org_id: int, reported_by: int, data: ShadowSightingCreate
    ) -> ShadowAISighting:
        now = datetime.now(timezone.utc)
        sighting = ShadowAISighting(
            org_id=org_id,
            tool_name=data.tool_name,
            domain=data.domain,
            detected_via=data.detected_via,
            user_hint=data.user_hint,
            notes=data.notes,
            display_meta=data.display_meta,
            status="new",
            reported_by=reported_by,
            seen_count=1,
            last_seen_at=now,
        )
        self.db.add(sighting)
        await self.db.commit()
        await self.db.refresh(sighting)
        return sighting

    async def record_repeat_sighting(self, sighting: ShadowAISighting, host: Optional[str] = None) -> ShadowAISighting:
        """
        Called by the telemetry pipeline when a re-observation matches an
        existing sighting: instead of creating a duplicate (or doing
        nothing and losing the signal), bump the counter and timestamp so
        the UI can distinguish "seen once, days ago" from "seen 200 times,
        still happening now". Deliberately does NOT commit - the caller
        (TelemetryService) owns the transaction and commits the whole
        batch at once.
        """
        meta = sighting.display_meta or {}
        if host and meta.get("kind") == "domain":
            hosts = meta.get("hosts") or [sighting.domain]
            if host not in hosts and len(hosts) < MAX_HOSTS:
                sighting.display_meta = {**meta, "hosts": [*hosts, host]}
        sighting.seen_count = (sighting.seen_count or 1) + 1
        sighting.last_seen_at = datetime.now(timezone.utc)
        self.db.add(sighting)
        return sighting

    async def list_sightings(
        self,
        org_id: int,
        status_filter: Optional[str] = None,
        skip: int = 0,
        limit: int = 50,
    ) -> "tuple[List[ShadowAISighting], int]":
        from sqlalchemy import func

        base = select(ShadowAISighting).where(ShadowAISighting.org_id == org_id)
        if status_filter:
            base = base.where(ShadowAISighting.status == status_filter)
        total = await self.db.scalar(
            select(func.count()).select_from(base.subquery())
        )
        result = await self.db.execute(
            base.order_by(ShadowAISighting.created_at.desc()).offset(skip).limit(limit)
        )
        return list(result.scalars().all()), int(total or 0)

    async def _get(self, sighting_id: int, org_id: int) -> ShadowAISighting:
        result = await self.db.execute(
            select(ShadowAISighting).where(
                ShadowAISighting.id == sighting_id,
                ShadowAISighting.org_id == org_id,
            )
        )
        sighting = result.scalar_one_or_none()
        if not sighting:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Shadow AI sighting not found",
            )
        return sighting

    async def update_status(
        self, sighting_id: int, org_id: int, data: ShadowSightingUpdate
    ) -> ShadowAISighting:
        sighting = await self._get(sighting_id, org_id)
        if data.status is not None:
            if sighting.status == "blocked":
                raise api_error(status.HTTP_409_CONFLICT, "shadow_ai.unblock_first")
            sighting.status = data.status
            sighting.resolved_at = (
                datetime.now(timezone.utc) if data.status in ("dismissed", "confirmed_shadow") else None)
            if data.status == "dismissed":
                for other in await self._same_service(sighting):
                    self._resolve(other, "dismissed")
        if data.notes is not None:
            sighting.notes = data.notes
        await self.db.commit()
        await self.db.refresh(sighting)
        return sighting

    async def register_as_provider(
        self, sighting_id: int, org_id: int, data: ShadowSightingRegister
    ) -> ShadowAISighting:
        sighting = await self._get(sighting_id, org_id)
        if sighting.status == "registered":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="This sighting has already been registered as a provider.",
            )

        provider = AIProvider(
            org_id=org_id,
            name=sighting.tool_name,
            type=data.provider_type,
            status="active",
            sla=data.provider_sla,
            risk_score=0.0,
        )
        self.db.add(provider)
        await self.db.flush()

        sighting.status = "registered"
        sighting.registered_provider_id = provider.id
        sighting.resolved_at = datetime.now(timezone.utc)

        # a registered AI service is an allowed one: its visits are logged only
        match = self._match(sighting, await self.catalog.matcher(org_id))
        if match:
            if _HOST.fullmatch(match.service):
                await self._decide(sighting, match, "allowed")
            for other in await self._same_service(sighting):
                self._resolve(other, "registered")
                other.registered_provider_id = provider.id

        await self.db.commit()
        await self.db.refresh(sighting)
        return sighting

    async def block(self, sighting_id: int, org_id: int) -> Tuple[ShadowAISighting, str]:
        """Close this AI service for the organization: its domain becomes
        blocked in the AI Domain Catalog. Returns the sighting and the domain."""
        sighting, match = await self._service_of(sighting_id, org_id)
        if sighting.status == "registered":
            raise api_error(status.HTTP_409_CONFLICT, "shadow_ai.registered_in_catalog")
        await self._decide(sighting, match, "blocked")
        for s in [sighting, *await self._same_service(sighting)]:
            self._resolve(s, "blocked")
        await self.db.commit()
        await self.db.refresh(sighting)
        return sighting, match.service

    async def unblock(self, sighting_id: int, org_id: int) -> Tuple[ShadowAISighting, str]:
        """Open the service again: its domain is unknown in the catalog, and
        the sighting is back in review."""
        sighting, match = await self._service_of(sighting_id, org_id)
        if match.policy_status == "blocked":
            # a registered service was allowed before the catalog blocked it
            await self._decide(sighting, match, "allowed" if sighting.status == "registered" else "unknown")
        if sighting.status in ("blocked", "dismissed"):
            sighting.status, sighting.resolved_at = "reviewing", None
        await self.db.flush()
        await self.follow_catalog(org_id)
        await self.db.commit()
        await self.db.refresh(sighting)
        return sighting, match.service

    async def follow_catalog(self, org_id: int) -> None:
        """After a change in the catalog: a sighting that says "blocked" of a
        service that no longer is goes back to review. Does not commit."""
        rows = (await self.db.execute(select(ShadowAISighting).where(
            ShadowAISighting.org_id == org_id, ShadowAISighting.status == "blocked"))).scalars().all()
        if not rows:
            return
        match = await self.catalog.matcher(org_id)
        for s in rows:
            m = self._match(s, match)
            if m is None or m.policy_status != "blocked":
                s.status, s.resolved_at = "reviewing", None

    @staticmethod
    def _resolve(sighting: ShadowAISighting, to: str) -> None:
        sighting.status = to
        sighting.resolved_at = datetime.now(timezone.utc)

    @staticmethod
    def _match(sighting: ShadowAISighting, match: Callable[[str], DomainMatch]) -> Optional[DomainMatch]:
        """What the catalog says about a sighting of an AI service; None for
        a local program, or a report without a real host name."""
        domain = (sighting.domain or "").strip().lower()
        kind = (sighting.display_meta or {}).get("kind")
        if kind == "domain" and domain:
            return match(domain)  # whatever a collector called a host
        return match(domain) if kind is None and _HOST.fullmatch(domain) else None

    async def policies(self, org_id: int, sightings: List[ShadowAISighting]) -> Dict[int, DomainMatch]:
        """sighting id -> the catalog's decision, for those about an AI service."""
        match = await self.catalog.matcher(org_id)
        found = ((s.id, self._match(s, match)) for s in sightings)
        return {i: m for i, m in found if m and _HOST.fullmatch(m.service)}

    async def _service_of(self, sighting_id: int, org_id: int) -> Tuple[ShadowAISighting, DomainMatch]:
        sighting = await self._get(sighting_id, org_id)
        match = self._match(sighting, await self.catalog.matcher(org_id))
        if match is None or not _HOST.fullmatch(match.service):
            raise api_error(status.HTTP_409_CONFLICT, "shadow_ai.not_a_service")
        return sighting, match

    async def _decide(self, sighting: ShadowAISighting, match: DomainMatch, policy_status: str) -> None:
        await self.catalog.set_status(
            sighting.org_id, match.service, policy_status,
            (match.tool_name or sighting.tool_name or "")[:255] or None, match.category)

    async def _same_service(self, sighting: ShadowAISighting) -> List[ShadowAISighting]:
        """The other unresolved sightings of the same service (or program):
        one decision covers them all."""
        match = self._match(sighting, await self.catalog.matcher(sighting.org_id))
        rows = await self._of_service(sighting.org_id, match.service) if match else []
        return [s for s in rows if s.id != sighting.id and s.status in (*OPEN_STATUSES, "dismissed")]

    async def _of_service(self, org_id: int, service: str) -> List[ShadowAISighting]:
        rows = (await self.db.execute(select(ShadowAISighting).where(
            ShadowAISighting.org_id == org_id,
            or_(ShadowAISighting.domain == service,
                ShadowAISighting.domain.endswith("." + service, autoescape=True)),
        ).order_by(ShadowAISighting.id.desc()))).scalars().all()
        match = await self.catalog.matcher(org_id)
        return [s for s in rows if (m := self._match(s, match)) and m.service == service]

    async def find_service_sighting(self, org_id: int, service: str) -> Optional[ShadowAISighting]:
        """The sighting new visits to a service are counted in, whatever was
        decided about it: an unresolved one, else the latest."""
        rows = await self._of_service(org_id, service)
        return next((s for s in rows if s.status in OPEN_STATUSES), rows[0] if rows else None)

    async def summary_counts(self, org_id: int) -> dict:
        result = await self.db.execute(
            select(ShadowAISighting.status, func.count(ShadowAISighting.id))
            .where(ShadowAISighting.org_id == org_id)
            .group_by(ShadowAISighting.status)
        )
        return {row[0]: row[1] for row in result.all()}

    async def find_local_sighting(self, org_id: int, key: str) -> Optional[ShadowAISighting]:
        """The sighting of a local program, port or model file (by its key,
        telemetry_service.py), whatever was decided about it: an unresolved
        one, else the latest."""
        rows = (await self.db.execute(select(ShadowAISighting).where(
            ShadowAISighting.org_id == org_id, ShadowAISighting.domain == key,
        ).order_by(ShadowAISighting.id.desc()))).scalars().all()
        return next((s for s in rows if s.status in OPEN_STATUSES), rows[0] if rows else None)

    # ------------------------------------------------------------ people
    # Who visited a domain sighting's AI service, read from the raw visits
    # (ai_telemetry_events, kept as long as Settings -> Data retention says).
    # user_hint is what the browser reported - the organization sets it by
    # policy for its extensions (userEmail); a browser without it counts as
    # one unidentified browser (its install id).

    @staticmethod
    def _hosts(sighting: ShadowAISighting) -> List[str]:
        """The hosts whose visits this sighting stands for."""
        meta = sighting.display_meta or {}
        if meta.get("kind") == "domain" and sighting.domain:
            return sorted({sighting.domain, *(meta.get("hosts") or [])})
        return []

    async def people_counts(self, org_id: int, sightings: List[ShadowAISighting]) -> Dict[int, Tuple[int, int]]:
        """sighting id -> (identified people, unidentified browsers)."""
        from app.models.ai_telemetry_event import AITelemetryEvent
        from app.schemas.telemetry import DOMAIN_EVENT_TYPE

        hosts = {s.id: self._hosts(s) for s in sightings}
        every = sorted({h for hs in hosts.values() for h in hs})
        if not every:
            return {}
        E = AITelemetryEvent
        who = (await self.db.execute(
            select(E.domain, E.user_hint, E.agent_id)
            .where(E.org_id == org_id, E.event_type == DOMAIN_EVENT_TYPE, E.domain.in_(every))
            .distinct()
        )).all()
        people: Dict[str, set] = {}
        browsers: Dict[str, set] = {}
        for host, user, browser in who:
            if user is not None:
                people.setdefault(host, set()).add(user)
            elif browser is not None:
                browsers.setdefault(host, set()).add(browser)
        return {
            i: (len(set().union(*(people.get(h, ()) for h in hs))),
                len(set().union(*(browsers.get(h, ()) for h in hs))))
            for i, hs in hosts.items() if hs
        }

    async def people(self, org_id: int, sighting_id: int) -> dict:
        from sqlalchemy import Integer, case, distinct, func

        from app.models.ai_telemetry_event import AITelemetryEvent
        from app.schemas.telemetry import DOMAIN_EVENT_TYPE

        sighting = await self._get(sighting_id, org_id)
        hosts = self._hosts(sighting)
        out = {"people": [], "unidentified_browsers": 0, "unidentified_visits": 0}
        if not hosts:
            return out
        E = AITelemetryEvent
        visits = (E.org_id == org_id, E.event_type == DOMAIN_EVENT_TYPE, E.domain.in_(hosts))
        # a browser reports each visit; a DNS or proxy log import one event
        # per person and computer with how many lines it stands for (hits)
        hits = func.coalesce(E.metadata_json["hits"].astext.cast(Integer), 1)
        blocked = func.coalesce(
            E.metadata_json["blocked_hits"].astext.cast(Integer),
            case((E.action_taken == "blocked", 1), else_=0),
        )
        rows = await self.db.execute(
            select(
                E.user_hint,
                func.sum(hits),
                func.sum(blocked),
                func.max(E.occurred_at),
            )
            .where(*visits, E.user_hint.is_not(None))
            .group_by(E.user_hint)
            .order_by(func.max(E.occurred_at).desc())
            .limit(500)
        )
        out["people"] = [
            {"user": u, "visits": int(n), "blocked": int(b), "last_seen_at": last} for u, n, b, last in rows.all()
        ]
        browsers, anon = (await self.db.execute(
            select(func.count(distinct(E.agent_id)), func.sum(hits)).where(*visits, E.user_hint.is_(None))
        )).one()
        out["unidentified_browsers"], out["unidentified_visits"] = int(browsers or 0), int(anon or 0)
        return out
