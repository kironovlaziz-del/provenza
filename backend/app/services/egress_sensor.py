# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza - https://github.com/kironovlaziz-del/provenza

"""
Business logic for the egress sensor API.

Nothing here touches the request/response cycle: it takes a session and
returns plain data, so it can be reused from background jobs (the offline
checker) without dragging FastAPI into it.
"""

import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Tuple

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.db_race import insert_or_get
from app.core.security import hash_api_key
from app.models.egress_sensor import (
    EgressPolicyRevision,
    EgressPolicySettings,
    EgressSensor,
    EgressSensorWorkload,
    EgressViolation,
    EgressWorkload,
    SensorActivity,)
from app.core.metrics import (
    OFFLINE_FLOOR,
    heartbeat_by_org,
    offline_after,
    sensor_activity_dropped_total,
    sensor_activity_inserted_total,
    sensor_event_time_rejected_total,
    sensor_violations_dropped_total,
    sensor_violations_inserted_total,
)
from app.schemas.egress_sensor import (HeartbeatIn, PolicyAllow, PolicyOut,
                                    PolicySettingsUpdate, PolicyWorkload, SensorWorkloadOut,
                                    ViolationIn)

logger = logging.getLogger(__name__)

SENSOR_KEY_PREFIX = "pvz_sensor_"
# How much of the key is shown in the UI so two keys can be told apart.
# The full key is 11 + 32 = 43 chars; the prefix we keep is 11 + 8 = 19.
KEY_DISPLAY_LEN = 19

# What the UI shows in the incident card; distinguishes this kind of incident
# from others.
INCIDENT_TYPE = "egress_violation"

# What a sensor may say about BPF LSM on its host (sensor/internal/daemon/bpflsm.go)
BPF_LSM_STATES = ("active", "inactive", "prepared", "unavailable")
# Only these actions produce an incident or a notification: observe mode is a
# record, not a signal.
_LOUD = ("alerted", "blocked")
# a governed process tried to get away from what governs it - leave its
# cgroup, switch the sensor off, touch a protected place (sensor/bpf/
# sensor.bpf.c, the tamper and protect hooks): refused in every mode, a
# critical incident, and the agent is quarantined (containment.sensor_attempt)
TAMPER_KINDS = ("cgroup_write", "bpffs_write", "bpf", "signal_sensor", "trace_sensor", "kernel_load",
                "file_write", "secret_read", "control_socket", "mount", "trap")
# every other kind the sensor sends is ordinary activity: recorded, and refused
# in enforce mode, but not an attempt to get away. scripts/check-sensor-kinds.sh
# fails CI unless each kind in sensor/internal/daemon/events.go (kindName) is in
# exactly one of TAMPER_KINDS and ACTIVITY_KINDS.
ACTIVITY_KINDS = ("connect", "send", "socket", "packet", "ingress", "dns", "family", "write",
                  "exec", "protected_path")
# the sensor's containment events (POST /containment) -> audit log actions
CONTAINMENT_ACTIONS = {
    "frozen": "processes_frozen",
    "killed": "processes_killed",
    "thawed": "processes_thawed",
    "refused": "processes_not_stopped",
    "failed": "processes_not_stopped",
}
CONTAINMENT_INCIDENT = "agent_processes_not_stopped"


def new_sensor_key() -> Tuple[str, str, str]:
    """Returns (plaintext, hash, display_prefix) for a new sensor key."""
    raw = SENSOR_KEY_PREFIX + secrets.token_hex(16)
    return raw, hash_api_key(raw), raw[:KEY_DISPLAY_LEN]


async def find_sensor_by_key(db: AsyncSession, raw_key: str) -> Optional[EgressSensor]:
    if not raw_key:
        return None
    result = await db.execute(
        select(EgressSensor).where(EgressSensor.key_hash == hash_api_key(raw_key))
    )
    return result.scalar_one_or_none()


# ---------------------------------------------------------------- revisions

async def revision_for(db: AsyncSession, org_id: int) -> int:
    """Read the current revision (0 if the org has never had a workload)."""
    result = await db.execute(
        select(EgressPolicyRevision).where(EgressPolicyRevision.org_id == org_id)
    )
    row = result.scalar_one_or_none()
    return row.revision if row else 0


async def bump_revision(db: AsyncSession, org_id: int) -> int:
    """Increment the organization's revision. Creates the row on first use.
    Callers are expected to commit; this only stages the change."""
    result = await db.execute(
        select(EgressPolicyRevision).where(EgressPolicyRevision.org_id == org_id)
    )
    row = result.scalar_one_or_none()
    if row is None:
        row, mine = await insert_or_get(
            db, EgressPolicyRevision(org_id=org_id, revision=1),
            lambda: db.scalar(select(EgressPolicyRevision).where(EgressPolicyRevision.org_id == org_id)))
        if mine:
            return row.revision
    # in the database, not from the value read above: two changes at once must
    # give two revisions, or a sensor holding the first would never fetch the second
    revision = (await db.execute(
        update(EgressPolicyRevision).where(EgressPolicyRevision.org_id == org_id)
        .values(revision=func.coalesce(EgressPolicyRevision.revision, 0) + 1)
        .returning(EgressPolicyRevision.revision))).scalar_one()
    await db.refresh(row)
    return revision


# ---------------------------------------------------------------- settings

# Values that used to be hardcoded in build_policy. Kept here so a fresh
# organization and an explicit settings row agree.
SETTINGS_DEFAULTS = {
    "refresh_seconds": 30,
    "heartbeat_seconds": 30,
    "default_mode": "observe",
    "default_dns": "off",
}


async def settings_for(db: AsyncSession, org_id: int) -> EgressPolicySettings:
    """Return the organization's policy settings, creating the row with
    defaults on first call. Callers commit; this only stages a new row."""
    row = (await db.execute(
        select(EgressPolicySettings).where(EgressPolicySettings.org_id == org_id)
    )).scalar_one_or_none()
    if row is not None:
        return row
    # every sensor polls for its policy: on a new organization several ask at once
    row, _ = await insert_or_get(
        db, EgressPolicySettings(org_id=org_id, **SETTINGS_DEFAULTS),
        lambda: db.scalar(select(EgressPolicySettings).where(EgressPolicySettings.org_id == org_id)))
    return row


async def update_settings(
    db: AsyncSession, org_id: int, actor_user_id: int, data: PolicySettingsUpdate
) -> EgressPolicySettings:
    """Apply an update to the organization's policy settings. Because the
    settings row may not exist yet, this reads through settings_for first,
    then applies only the fields the caller sent."""
    row = await settings_for(db, org_id)
    fields = data.model_dump(exclude_unset=True)
    for k, v in fields.items():
        setattr(row, k, v)
    row.updated_by = actor_user_id
    await db.flush()
    return row


# ---------------------------------------------------------------- policy

def _allow_rules(raw: Any) -> list[PolicyAllow]:
    """Turn the JSONB stored on the workload into PolicyAllow objects.

    The stored shape is what WorkloadIn validated: {dest|source, ports,
    protocols}. Unknown keys are dropped so a hand-edited row cannot leak
    something the sensor does not expect.
    """
    if not isinstance(raw, list):
        return []
    out: list[PolicyAllow] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        dest = item.get("dest")
        source = item.get("source")
        ports = item.get("ports") or []
        protocols = item.get("protocols") or []
        out.append(PolicyAllow(
            dest=dest if dest else None,
            source=source if source else None,
            ports=[int(p) for p in ports],
            protocols=[str(p) for p in protocols],
        ))
    return out


async def forced_isolation(db: AsyncSession, org_id: int, workloads) -> dict:
    """Workloads that must have no network now, whatever their own setting:
    every one while the organization's AI traffic is stopped (kill switch),
    and those linked to an agent that is not active (stopped, quarantined,
    suspended, retired or gone). workload id -> reason."""
    return {wid: reason for wid, (reason, _) in (await forced_stops(db, org_id, workloads)).items()}


async def forced_stops(db: AsyncSession, org_id: int, workloads) -> dict:
    """forced_isolation, with what becomes of each workload's processes
    (the sensor, sensor/internal/daemon/contain.go): workload id ->
    (reason, "freeze" | "kill").

      kill    a kill switch holds the agent (an agent, team or organization-
              wide stop, the organization's AI traffic stopped); the agent
              retired or gone - its processes are killed, and whatever
              starts there again stays frozen
      freeze  the agent quarantined (automatic containment may be a false
              alarm) or suspended by hand - its processes wait, and go on
              when it is active again
      None    a workload no agent is linked to: while the organization's AI
              traffic is stopped its network is cut, its processes - some
              service an administrator governs - are not touched

    Either way they are thawed when the agent is active again."""
    from app.models.agent import Agent
    from app.services.kill_switch import active_events, covering, traffic_stop

    if not workloads:
        return {}
    if await traffic_stop(db, org_id) is not None:
        return {w.id: ("org_traffic_stopped", "kill" if w.agent_id is not None else None) for w in workloads}
    agent_ids = {w.agent_id for w in workloads if w.agent_id is not None}
    if not agent_ids:
        return {}
    agents = {a.id: a for a in (await db.execute(
        select(Agent).where(Agent.org_id == org_id, Agent.id.in_(agent_ids))
    )).scalars()}
    events = None
    out = {}
    for w in workloads:
        if w.agent_id is None:
            continue
        agent = agents.get(w.agent_id)
        status_ = agent.status if agent is not None else None
        if status_ == "active":
            continue
        if status_ in ("quarantined", "suspended"):
            if status_ == "suspended":
                if events is None:
                    events = await active_events(db, org_id)
                processes = "kill" if await covering(db, agent, events) is not None else "freeze"
            else:
                processes = "freeze"
        else:  # retired, gone, anything else that is not running
            processes = "kill"
        out[w.id] = (f"agent_{status_ or 'missing'}", processes)
    return out


async def _policy_workloads(db: AsyncSession, org_id: int):
    return (await db.execute(
        select(EgressWorkload)
        .where(
            EgressWorkload.org_id == org_id,
            EgressWorkload.enabled.is_(True),
            EgressWorkload.deleted_at.is_(None),
        )
        .order_by(EgressWorkload.id.asc())
    )).scalars().all()


async def places_for(db: AsyncSession, org_id: int, workloads) -> dict[int, list[dict[str, Any]]]:
    """The organization's own places each workload may neither open nor change,
    or is only observed at: workload id -> [{"path", "mode"}], from the modules
    that keep them (docs/modules.md). A path named twice holds as the stricter
    of the two says. What a sensor would not accept raises: it would refuse the
    whole policy."""
    from app.core import modules
    from app.schemas.egress_sensor import PLACE_MODES, PLACES_MAX, rule_paths

    if not workloads:
        return {}
    found: dict[int, dict[str, int]] = {}
    for provider in modules.sensor_places():
        for wid, places in (await provider(db, org_id, workloads)).items():
            mine = found.setdefault(wid, {})
            for p in places:
                mine[p["path"]] = max(mine.get(p["path"], 0), PLACE_MODES.index(p["mode"]))
    out = {}
    for wid, mine in found.items():
        if not mine:
            continue
        rule_paths(list(mine))
        if "/" in mine or len(mine) > PLACES_MAX:
            raise ValueError(f"workload {wid}: at most {PLACES_MAX} protected paths, and never /")
        out[wid] = [{"path": path, "mode": PLACE_MODES[mine[path]]} for path in sorted(mine)]
    return out


def clean_places(places: list[dict[str, Any]]) -> list[dict[str, str]]:
    """What a sensor says of the places on its host, as it is kept: the known
    fields of entries that look right, bounded."""
    from app.schemas.egress_sensor import PLACE_STATES

    return [{"path": p["path"], "state": p["state"]} for p in places[:2000]
            if isinstance(p.get("path"), str) and p["path"].startswith("/") and len(p["path"]) <= 4096
            and "\x00" not in p["path"] and p.get("state") in PLACE_STATES]


async def policy_version(db: AsyncSession, org_id: int) -> str:
    """The policy's version (and ETag): the revision, plus a digest of what the
    kill switch and agent statuses isolate and of the organization's own places
    - those change without a workload edit, and the sensors must notice at
    their next poll."""
    import hashlib
    import json

    from app.services import stop_receipt

    rev = await revision_for(db, org_id)
    workloads = await _policy_workloads(db, org_id)
    forced = await forced_stops(db, org_id, workloads)
    stops = await stop_receipt.sensor_stops_for(db, org_id)
    places = await places_for(db, org_id, workloads)
    if not forced and not stops and not places:
        return str(rev)
    seen = [sorted((k, list(v)) for k, v in forced.items()), stops] + ([sorted(places.items())] if places else [])
    digest = hashlib.sha256(json.dumps(seen).encode()).hexdigest()[:12]
    return f"{rev}-{digest}"


async def build_policy(db: AsyncSession, org_id: int) -> PolicyOut:
    """Assemble the policy document for the sensor.

    Only workloads that are enabled and not soft-deleted are included.
    Their order is the id order: the sensor assigns each workload an index
    that positions its per-workload DNS proxy port, so a stable order keeps
    a sensor's ports stable across polls.
    """
    result = await db.execute(
        select(EgressWorkload)
        .where(
            EgressWorkload.org_id == org_id,
            EgressWorkload.enabled.is_(True),
            EgressWorkload.deleted_at.is_(None),
        )
        .order_by(EgressWorkload.id.asc())
    )
    workloads = result.scalars().all()
    forced = await forced_stops(db, org_id, workloads)
    places = await places_for(db, org_id, workloads)

    out_workloads: list[PolicyWorkload] = []
    for w in workloads:
        out_workloads.append(PolicyWorkload(
            id=w.id,
            name=w.name,
            agent_id=w.agent_id,
            cgroup_patterns=list(w.cgroup_patterns or []),
            run_as_users=list(w.run_as_users or []),
            egress_allow=_allow_rules(w.egress_allow),
            ingress_allow=_allow_rules(w.ingress_allow),
            dns=w.dns or "off",
            mode=w.mode or "observe",
            isolated=bool(w.isolated) or w.id in forced,
            isolated_reason=w.isolated_reason if w.isolated else (forced[w.id][0] if w.id in forced else None),
            processes=(forced[w.id][1] if w.id in forced else None) or "run",
            files_mode=w.files_mode or "off",
            exec_mode=w.exec_mode or "off",
            write_allow=list(w.write_allow or []),
            exec_allow=list(w.exec_allow or []),
            places=places.get(w.id),
        ))

    settings = await settings_for(db, org_id)
    from app.schemas.egress_sensor import PolicyStop
    from app.services import stop_receipt

    stops = await stop_receipt.sensor_stops_for(db, org_id)

    return PolicyOut(
        schema=1,
        version=await policy_version(db, org_id),
        refresh_seconds=settings.refresh_seconds,
        heartbeat_seconds=settings.heartbeat_seconds,
        workloads=out_workloads,
        stops=[PolicyStop(**s) for s in stops] or None,
    )


PRUNE_CHUNK = 5000


async def _record_prune_status(
    db: AsyncSession, *, org_id: int, table: str, rows: int, error: str | None,
) -> None:
    """Persist one organization's outcome of the last prune so /metrics can
    surface it (update_db_gauges reads it on each scrape; a counter in the
    Celery worker process would never reach the API's /metrics).

    rows is what this organization's prune deleted. last_pruned_at is the
    last *successful* prune: a failed one sets the error and leaves the time
    alone, so both the failure flag and the growing age show it.
    """
    s = await settings_for(db, org_id)
    if table == "activity":
        s.activity_last_prune_rows = rows
        s.activity_last_prune_error = error[:500] if error else None
        if error is None:
            s.activity_last_pruned_at = now_utc()
    else:
        s.violation_last_prune_rows = rows
        s.violation_last_prune_error = error[:500] if error else None
        if error is None:
            s.violation_last_pruned_at = now_utc()
    await db.flush()


async def _prune_table(
    db: AsyncSession, *, table: str, model, retention_column, default_days: int, chunk: int,
) -> int:
    """Delete rows of model older than each organization's retention.

    Retention is per organization (retention_column of EgressPolicySettings);
    an organization without a settings row falls back to default_days, and
    0 keeps its rows forever. Each chunk is its own transaction, so a large
    backlog (a long outage, a shortened retention) neither holds one long
    lock nor loses the chunks already deleted when a later one fails.

    One organization's failure is recorded as its error and does not stop
    the others. Every organization with rows or settings gets a status.
    """
    retentions = {
        org_id: days
        for org_id, days in (
            await db.execute(select(EgressPolicySettings.org_id, retention_column))
        ).all()
    }
    org_ids = set(retentions) | set(
        (await db.execute(select(model.org_id).distinct())).scalars().all()
    )

    total = 0
    for org_id in sorted(org_ids):
        days = retentions.get(org_id, default_days)
        rows = 0
        error = None
        if days > 0:
            cutoff = now_utc() - timedelta(days=days)
            try:
                while True:
                    ids = (
                        await db.execute(
                            select(model.id)
                            .where(model.org_id == org_id, model.created_at < cutoff)
                            .limit(chunk)
                        )
                    ).scalars().all()
                    if not ids:
                        break
                    await db.execute(delete(model).where(model.id.in_(ids)))
                    await db.commit()
                    rows += len(ids)
                    if len(ids) < chunk:
                        break
            except Exception as exc:
                await db.rollback()
                error = f"{type(exc).__name__}: {exc}"
                logger.exception("prune failed", extra={"table": table, "org_id": org_id})
        await _record_prune_status(db, org_id=org_id, table=table, rows=rows, error=error)
        await db.commit()
        total += rows
        if rows:
            logger.info("pruned %s", table, extra={"org_id": org_id, "rows": rows})
    return total


async def prune_sensor_activity(
    db: AsyncSession, default_days: int = 30, chunk: int = PRUNE_CHUNK,
) -> int:
    """Delete sensor_activity rows past each organization's retention
    (EgressPolicySettings.activity_retention_days). Called hourly by the
    egress_sensor.prune_activity task; see _prune_table."""
    return await _prune_table(
        db, table="activity", model=SensorActivity,
        retention_column=EgressPolicySettings.activity_retention_days,
        default_days=default_days, chunk=chunk,
    )


async def prune_violations(
    db: AsyncSession, default_days: int = 30, chunk: int = PRUNE_CHUNK,
) -> int:
    """Delete egress_violations rows past each organization's retention
    (EgressPolicySettings.violation_retention_days). Called hourly by the
    egress_sensor.prune_violations task; see _prune_table."""
    return await _prune_table(
        db, table="violations", model=EgressViolation,
        retention_column=EgressPolicySettings.violation_retention_days,
        default_days=default_days, chunk=chunk,
    )


async def ingest_heartbeat(
    db: AsyncSession, sensor: EgressSensor, data: HeartbeatIn
) -> None:
    """Apply a heartbeat to a sensor.

    Two writes happen here, both under the caller's transaction:

      * the sensor row - version, hostname, hooks, warnings, errors, the
        dropped-event counter, last_seen_at;
      * the per-workload snapshot rows - cgroups and DNS counters for every
        workload the sensor says it governs.

    A workload the sensor reports but this organization does not have is
    dropped (with a log line): that is a deleted workload, and the sensor
    picks up the new policy on its next poll. A snapshot row this sensor
    had before, and no longer reports, is deleted: the workload either
    left the policy or the sensor's view of it changed.
    """
    # -------- sensor row
    sensor.hostname = data.hostname
    sensor.version = data.version
    sensor.kernel = data.kernel
    sensor.enforcing = data.enforcing
    sensor.hooks = list(data.hooks or [])
    sensor.warnings = list(data.warnings or [])
    sensor.errors = list(data.errors or [])
    sensor.bpf_lsm = data.bpf_lsm if data.bpf_lsm in BPF_LSM_STATES else None
    if data.units is not None:
        from app.services.agent_network import clean_units

        sensor.units = clean_units(data.units)
        sensor.units_at = now_utc()
    if data.places is not None:
        sensor.places = clean_places(data.places)
    sensor.dropped_events = data.dropped_events
    sensor.config_version = data.config_version
    sensor.last_seen_at = now_utc()
    trust = {}
    if data.signed_policy is not None:
        trust["signed_policy"] = data.signed_policy.model_dump(exclude_none=True)
    if data.proxy_runs:
        trust["proxy_runs"] = [r.model_dump(exclude_none=True) for r in data.proxy_runs]
    sensor.trust = trust or None
    if data.allowed_total is not None:
        sensor.allowed_total = data.allowed_total
    if data.denied_total is not None:
        sensor.denied_total = data.denied_total
    if data.observed_total is not None:
        sensor.observed_total = data.observed_total
    if data.allowed_per_min is not None:
        sensor.allowed_per_min = data.allowed_per_min
    if data.denied_per_min is not None:
        sensor.denied_per_min = data.denied_per_min
    if data.observed_per_min is not None:
        sensor.observed_per_min = data.observed_per_min

    # -------- per-workload snapshot
    reported = data.workloads or []
    if not reported:
        # No workloads in the payload: nothing to upsert, and any rows this
        # sensor had are stale. Clean them so the UI does not show ghost
        # cgroups after a policy narrowed down to zero workloads.
        await db.execute(
            delete(EgressSensorWorkload).where(EgressSensorWorkload.sensor_id == sensor.id)
        )
        return

    wids = {w.id for w in reported}
    known = set((await db.execute(
        select(EgressWorkload.id).where(
            EgressWorkload.org_id == sensor.org_id,
            EgressWorkload.id.in_(wids),
        )
    )).scalars())

    # Existing rows for this sensor: what we have to update, and what we
    # have to delete because the sensor no longer reports it.
    existing = {row.workload_id: row for row in (await db.execute(
        select(EgressSensorWorkload).where(EgressSensorWorkload.sensor_id == sensor.id)
    )).scalars()}

    seen: set[int] = set()
    for w in reported:
        if w.id not in known:
            logger.warning(
                "egress_sensor %s: heartbeat reports unknown workload %d, dropped",
                sensor.id, w.id,
            )
            continue
        seen.add(w.id)
        privileged = list(w.privileged or [])
        port = w.dns_port
        if w.id in existing:
            row = existing[w.id]
            row.cgroups = w.cgroups
            row.processes = w.processes
            row.privileged = privileged
            row.dns_port = port
            row.dns_total = w.dns_total
            row.dns_allowed = w.dns_allowed
            row.dns_denied = w.dns_denied
            # updated_at is onupdate=func.now(); flush will bump it.
        else:
            db.add(EgressSensorWorkload(
                org_id=sensor.org_id,
                sensor_id=sensor.id,
                workload_id=w.id,
                cgroups=w.cgroups,
                processes=w.processes,
                privileged=privileged,
                dns_port=port,
                dns_total=w.dns_total,
                dns_allowed=w.dns_allowed,
                dns_denied=w.dns_denied,
            ))

    for wid, row in existing.items():
        if wid not in seen:
            await db.delete(row)

    await db.flush()


async def workloads_for_sensor(
    db: AsyncSession, sensor_id: int
) -> list[SensorWorkloadOut]:
    """The sensor's latest per-workload snapshot, joined with names, sorted
    by workload id. Only workloads of the sensor's organization are shown,
    so a workload that left the policy drops out even before the sensor's
    next heartbeat."""
    rows = (await db.execute(
        select(EgressSensorWorkload, EgressWorkload.name)
        .join(EgressWorkload, EgressWorkload.id == EgressSensorWorkload.workload_id)
        .where(EgressSensorWorkload.sensor_id == sensor_id)
        .order_by(EgressSensorWorkload.workload_id.asc())
    )).all()

    out: list[SensorWorkloadOut] = []
    for snap, name in rows:
        out.append(SensorWorkloadOut(
            workload_id=snap.workload_id,
            workload_name=name,
            cgroups=snap.cgroups,
            processes=snap.processes,
            privileged=list(snap.privileged or []),
            dns_port=snap.dns_port,
            dns_total=snap.dns_total,
            dns_allowed=snap.dns_allowed,
            dns_denied=snap.dns_denied,
            updated_at=snap.updated_at,
        ))
    return out


def policy_etag(version: str) -> str:
    """The value of the ETag header; the sensor compares it to If-None-Match
    and echoes it back verbatim. It carries the quotes around the version,
    matching what sensor/internal/client/client.go sends."""
    return f'"{version}"'


async def ingest_containment(db: AsyncSession, sensor: EgressSensor, events) -> int:
    """What a sensor did to workloads' processes (froze, killed, thawed) or
    could not do (refused, failed): each goes to the organization's signed
    audit log; a stop that did not happen is also an incident on the agent,
    so a person knows its processes may still be running. Returns how many
    were dropped (a workload not of this organization)."""
    from app.models.agent_action import AgentIncident
    from app.services.audit_service import AuditService

    if not events:
        return 0
    wids = {e.workload_id for e in events}
    by_id = dict((await db.execute(
        select(EgressWorkload.id, EgressWorkload.agent_id).where(
            EgressWorkload.org_id == sensor.org_id, EgressWorkload.id.in_(wids))
    )).all())
    dropped = 0
    now = now_utc()
    for e in events:
        if e.workload_id not in by_id:
            dropped += 1
            continue
        agent_id = by_id[e.workload_id]
        when = event_time(e.ts, now)
        meta = {
            "sensor_id": sensor.id,
            "sensor_name": sensor.name,
            "hostname": sensor.hostname,
            "workload_id": e.workload_id,
            "agent_id": agent_id,
            "cgroup": e.cgroup,
            "processes": e.processes,
            "at": (when or now).isoformat(),
        }
        if e.reason:
            meta["reason"] = e.reason
        await AuditService(db).log(sensor.org_id, None, "egress_workload", e.workload_id,
                                   CONTAINMENT_ACTIONS[e.action], meta)
        if e.action in ("refused", "failed") and agent_id is not None:
            db.add(AgentIncident(
                org_id=sensor.org_id,
                agent_id=agent_id,
                incident_type=CONTAINMENT_INCIDENT,
                severity="high",
                details={**meta, "action": e.action},
                resolved=False,
            ))
    if dropped:
        logger.warning("egress_sensor %s: dropped %d containment events for unknown workloads", sensor.id, dropped)
    return dropped


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


# Event times come from the sensor's clock (the kernel's, converted on the
# host). Inside this window they are kept: a sensor posts what it buffered
# while the control plane was unreachable. Outside it - a host with a wrong
# clock, or a sensor key used to date events into the past (so retention
# deletes them at once) or into the future (so they never age out and stay
# at the top of every feed) - the server's own time is used instead.
EVENT_TIME_PAST = timedelta(days=7)
EVENT_TIME_FUTURE = timedelta(minutes=5)


def event_time(ts: Optional[datetime], now: datetime) -> Optional[datetime]:
    """The time to store for an event, or None for "now" (the column
    default). A time without a zone is taken as UTC."""
    if ts is None:
        return None
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    if now - EVENT_TIME_PAST <= ts <= now + EVENT_TIME_FUTURE:
        return ts
    return None


def _note_rejected_times(sensor: EgressSensor, n: int, stream: str) -> None:
    if n:
        sensor_event_time_rejected_total.inc(n)
        logger.warning(
            "egress_sensor %s: %d %s events dated outside [-%s, +%s] of the server's "
            "clock; stored with the server's time (is the host's clock right?)",
            sensor.id, n, stream, EVENT_TIME_PAST, EVENT_TIME_FUTURE,
        )


# ---------------------------------------------------------------- violations

async def ingest_violations(
    db: AsyncSession, sensor: EgressSensor, events: list[ViolationIn]
) -> int:
    """Validate, insert, create incidents for agent-linked workloads, and
    send one notification per batch. Returns the number of events dropped
    because their workload_id is not this organization's.

    An event is dropped (and logged) when its workload_id is not in the
    organization: that happens when a sensor reports for a workload that was
    deleted between its last config fetch and now. The sensor gets the new
    config on its next poll and stops reporting for it.

    Every event in the batch is inserted first: an alert mode violation is a
    record, not a signal, so a broken notification channel cannot lose it.
    """
    if not events:
        return 0

    wids = {e.workload_id for e in events}
    rows = (await db.execute(
        select(EgressWorkload.id, EgressWorkload.agent_id).where(
            EgressWorkload.org_id == sensor.org_id,
            EgressWorkload.id.in_(wids),
        )
    )).all()
    by_id = {wid: agent_id for wid, agent_id in rows}

    accepted: list[ViolationIn] = []
    dropped = 0
    bad_times = 0
    now = now_utc()
    for e in events:
        if e.workload_id not in by_id:
            dropped += 1
            continue
        accepted.append(e)
        kwargs = dict(
            org_id=sensor.org_id,
            sensor_id=sensor.id,
            workload_id=e.workload_id,
            action=e.action,
            kind=e.kind,
            protocol=e.protocol,
            dst_ip=e.dst_ip,
            dst_port=e.dst_port,
            dst_name=e.dst_name,
            comm=e.comm,
            cgroup=e.cgroup,
            isolated=e.isolated,
            count=e.count,
        )
        when = event_time(e.ts, now)
        if when is not None:
            kwargs["created_at"] = when
        elif e.ts is not None:
            bad_times += 1
        db.add(EgressViolation(**kwargs))
    _note_rejected_times(sensor, bad_times, "violation")

    if dropped:
        logger.warning(
            "egress_sensor %s: dropped %d events for unknown workload ids %s",
            sensor.id, dropped, sorted(wids - by_id.keys()),
        )

    # One incident per (workload, action, kind, destination) for loud events
    # on agent-linked workloads. Observe mode stays silent.
    from app.models.agent_action import AgentIncident
    seen: set[tuple] = set()
    for e in accepted:
        agent_id = by_id[e.workload_id]
        if e.action not in _LOUD or agent_id is None:
            continue
        key = (e.workload_id, e.action, e.kind, e.dst_ip, e.dst_port, e.dst_name)
        if key in seen:
            continue
        seen.add(key)
        severity = "high" if e.action == "blocked" else "medium"
        if e.kind in TAMPER_KINDS:
            severity = "critical"  # it tried to get away from what governs it
        db.add(AgentIncident(
            org_id=sensor.org_id,
            agent_id=agent_id,
            incident_type=INCIDENT_TYPE,
            severity=severity,
            details={
                "sensor_id": sensor.id,
                "sensor_name": sensor.name,
                "workload_id": e.workload_id,
                "kind": e.kind,
                "protocol": e.protocol,
                "dst_ip": e.dst_ip,
                "dst_port": e.dst_port,
                "dst_name": e.dst_name,
                "comm": e.comm,
                "count": e.count,
            },
            resolved=False,
        ))

    await db.flush()

    # an attempt to get away from what governs it: the agent is quarantined
    from app.services import containment
    attempts: dict = {}
    for e in accepted:
        agent_id = by_id[e.workload_id]
        if e.action == "blocked" and e.kind in TAMPER_KINDS and agent_id is not None and agent_id not in attempts:
            attempts[agent_id] = e
    for agent_id, e in attempts.items():
        await containment.sensor_attempt(db, sensor.org_id, agent_id, {
            "sensor_id": sensor.id, "sensor_name": sensor.name, "hostname": sensor.hostname,
            "workload_id": e.workload_id, "kind": e.kind, "path": e.dst_name, "comm": e.comm})

    loud = [e for e in accepted if e.action in _LOUD]
    if loud:
        blocked = sum(1 for e in loud if e.action == "blocked")
        alerted = len(loud) - blocked
        try:
            from app.services import notification_service
            await notification_service.notify(
                db, sensor.org_id,
                event_type="egress_violation",
                subject=f"Egress violations on {sensor.name}",
                message=f"{blocked} blocked, {alerted} alerted ({len(accepted)} events in batch)",
                metadata={
                    "sensor_id": sensor.id,
                    "sensor_name": sensor.name,
                    "blocked": blocked,
                    "alerted": alerted,
                    "severity": "high" if blocked else "medium",
                },
            )
        except Exception as exc:  # best-effort, must not lose the record
            logger.warning("egress_sensor %s: notification failed: %s", sensor.id, exc)

    if dropped:
        sensor_violations_dropped_total.inc(dropped)
    accepted = len(events) - dropped
    if accepted:
        sensor_violations_inserted_total.inc(accepted)
    return dropped


# ---------------------------------------------------------------- offline

async def ingest_activities(db, sensor, events):
    """Store a batch of sampled allowed connections.

    Mirrors ingest_violations: events whose workload_id is not this
    organization's are dropped and counted. No incidents, no notifications,
    no counter bumps -- activity is read-only telemetry.
    """
    if not events:
        return 0

    wids = {e.workload_id for e in events}
    q = select(EgressWorkload.id).where(
        EgressWorkload.id.in_(wids),
        EgressWorkload.org_id == sensor.org_id,
    )
    valid = {row[0] for row in (await db.execute(q)).all()}

    dropped = 0
    bad_times = 0
    now = now_utc()
    rows = []
    for e in events:
        if e.workload_id not in valid:
            dropped += 1
            continue
        kwargs = dict(
            org_id=sensor.org_id,
            sensor_id=sensor.id,
            workload_id=e.workload_id,
            action=e.action,
            kind=e.kind,
            protocol=e.protocol or None,
            dst_ip=e.dst_ip,
            dst_port=e.dst_port,
            dst_name=e.dst_name,
            comm=e.comm,
            cgroup=e.cgroup,
            isolated=e.isolated,
            count=e.count,
        )
        when = event_time(e.ts, now)
        if when is not None:
            kwargs["created_at"] = when
        elif e.ts is not None:
            bad_times += 1
        rows.append(SensorActivity(**kwargs))
    _note_rejected_times(sensor, bad_times, "activity")

    if rows:
        db.add_all(rows)
    if dropped:
        sensor_activity_dropped_total.inc(dropped)
    accepted = len(events) - dropped
    if accepted:
        sensor_activity_inserted_total.inc(accepted)
    return dropped

async def warn_offline_sensors(db: AsyncSession) -> int:
    """Warn once per silent sensor. A sensor counts as silent when it has
    sent at least one heartbeat and has missed three in a row since, never
    sooner than five minutes (metrics.offline_after, per organization).
    We warn when offline_notified_at is null or older than the last heartbeat
    (meaning: it came back after we warned, then went silent again).

    Returns the number of sensors warned.
    """
    # the floor narrows the query; each organization's heartbeat decides
    threshold = now_utc() - OFFLINE_FLOOR
    rows = (await db.execute(
        select(EgressSensor).where(
            EgressSensor.enabled.is_(True),
            EgressSensor.revoked_at.is_(None),
            EgressSensor.last_seen_at.isnot(None),
            EgressSensor.last_seen_at < threshold,
            or_(
                EgressSensor.offline_notified_at.is_(None),
                EgressSensor.offline_notified_at < EgressSensor.last_seen_at,
            ),
        )
    )).scalars().all()

    now = now_utc()
    beats = await heartbeat_by_org(db) if rows else {}
    rows = [s for s in rows if now - s.last_seen_at > offline_after(beats.get(s.org_id))]
    warned = 0
    for s in rows:
        try:
            from app.services import notification_service
            await notification_service.notify(
                db, s.org_id,
                event_type="egress_sensor_offline",
                subject=f"Sensor {s.name} is not reporting",
                message=f"Last heartbeat {s.last_seen_at.isoformat()} (host {s.hostname or 'unknown'}).",
                metadata={
                    "sensor_id": s.id,
                    "sensor_name": s.name,
                    "hostname": s.hostname,
                    "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else None,
                    "severity": "high",
                },
            )
        except Exception as exc:
            logger.warning("offline notification for sensor %s failed: %s", s.id, exc)
            continue
        s.offline_notified_at = now
        warned += 1
    await db.flush()
    return warned
