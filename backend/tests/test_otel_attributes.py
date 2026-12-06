# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
The OpenTelemetry export sends exactly the attributes docs/opentelemetry.md
lists for each kind of event: none more, none fewer. The table is the export's
allowlist; a new attribute goes into the table first, or this test fails.
"""

import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app.core.config import settings
from app.models.agent_action import ActionCheck, AgentAction, AgentIncident
from app.models.audit_log import AIAuditLog
from app.models.delegation import DelegationHop
from app.models.egress_sensor import EgressViolation
from app.models.gateway import GatewayCall
from app.services import otel_export
from app.services.egress_sensor import TAMPER_KINDS

DOC = Path(__file__).resolve().parents[2] / "docs" / "opentelemetry.md"

# the table's "events" column -> the export's kinds
EVENTS = {
    "all": set(otel_export.KINDS),
    "checked": {"action.checked"},
    "recorded": {"action.recorded"},
    "LLM": {"llm.call"},
    "delegation": {"delegation.hop"},
    "incident": {"incident.created"},
    "sensor": {"sensor.event", "sensor.containment"},
    "sensor event": {"sensor.event"},
    "containment": {"sensor.containment"},
}


def _doc_table():
    """kind -> the attribute names the documentation lists for it."""
    allowed = {k: set() for k in otel_export.KINDS}
    rows = 0
    for line in DOC.read_text().splitlines():
        m = re.match(r"^\| (`[^|]+`) \| ([^|]+) \|", line)
        if not m or "." not in m.group(1):
            continue
        names, first = [], None
        for name in re.findall(r"`([^`]+)`", m.group(1)):
            if name.startswith("."):    # `.depth` after `pvp.delegation.to_agent.id`
                name = ".".join(first.split(".")[:2]) + name
            first = first or name
            names.append(name)
        kinds = set()
        for word in (w.strip() for w in m.group(2).split(",")):
            assert word in EVENTS, f"docs/opentelemetry.md: unknown events column value {word!r}"
            kinds |= EVENTS[word]
        for k in kinds:
            allowed[k].update(names)
        rows += 1
    assert rows >= 20, "the attribute table of docs/opentelemetry.md was not found"
    return allowed


def _keys(rec):
    return {a["key"] for a in rec["attributes"]}


NOW = datetime(2026, 12, 6, tzinfo=timezone.utc)
NAMES = {7: "billing-agent", 8: "helper-agent"}
SENSORS = {3: ("host-a sensor", "host-a")}
WORKLOADS = {9: 7}
TRACE = {"trace_id": "0af7651916cd43dd8448eb211c80319c", "span_id": "b7ad6b7169203331"}


def _violation(kind, target):
    return EgressViolation(id=5, org_id=1, sensor_id=3, workload_id=9, action="blocked", kind=kind,
                           protocol="TCP", dst_ip="203.0.113.5", dst_port=443, dst_name=target,
                           comm="python3", cgroup="/agents/9", count=2, isolated=True, created_at=NOW)


# rows as the database holds them, every field the export reads filled in,
# and every branch that adds attributes taken
ROWS = {
    "action.checked": [ActionCheck(
        id=1, org_id=1, agent_id=7, chain_id="c-1", action_type="tool_call", tool_name="stripe.charge",
        decision="denied", reason="ASI02: amount over the limit", reason_code="argument.max_exceeded",
        policy_id=3, incident_type="policy_violation", created_at=NOW, **TRACE)],
    "action.recorded": [AgentAction(
        id=2, org_id=1, agent_id=7, chain_id="c-1", action_type="tool_call", tool_name="stripe.charge",
        policy_check_result="allowed", reason="ASI02 checked", reason_code="policy.allowed", policy_id=3,
        duration_ms=12.5, check_id=41, executed_by="mcp_gateway", evidence_sha256="ab" * 32,
        created_at=NOW, **TRACE)],
    "llm.call": [GatewayCall(
        id=3, org_id=1, agent_id=7, chain_id="c-1", model="gpt-x", status="completed", latency_ms=300,
        prompt_tokens=10, completion_tokens=20, provider_id=2, flags=["pii"], reason="ASI01",
        created_at=NOW, **TRACE)],
    "delegation.hop": [DelegationHop(
        id=4, org_id=1, chain_id="c-1", from_agent_id=7, to_agent_id=8, depth=1,
        delegated_capabilities=["read"], verified=True, created_at=NOW)],
    "incident.created": [AgentIncident(
        id=5, org_id=1, agent_id=7, chain_id="c-1", incident_type="capability_escalation", severity="high",
        created_at=NOW)],
    "sensor.event": [_violation("connect", "api.example.com"), _violation("write", "/etc/app.conf"),
                     _violation("exec", "/usr/bin/curl"), _violation(sorted(TAMPER_KINDS)[0], "/sys/fs/cgroup")],
    "sensor.containment": [AIAuditLog(
        id=6, org_id=1, action="processes_frozen", entity_type="egress_workload", entity_id=9, created_at=NOW,
        metadata_json={"workload_id": 9, "agent_id": 7, "sensor_id": 3, "sensor_name": "host-a sensor",
                       "hostname": "host-a", "processes": 4, "cgroup": "/agents/9", "at": NOW.isoformat()})],
}


def test_every_kind_is_exercised():
    assert set(ROWS) == set(otel_export.KINDS)


@pytest.mark.parametrize("kind", otel_export.KINDS)
def test_the_export_sends_exactly_the_documented_attributes(kind):
    allowed = _doc_table()[kind]
    sent = set()
    for row in ROWS[kind]:
        ev = otel_export.to_event(kind, row, SENSORS, WORKLOADS)
        rec = otel_export.record(kind, ev, row, NAMES)
        extra = _keys(rec) - allowed
        assert not extra, f"pvp.{kind} sends attributes docs/opentelemetry.md does not list: {sorted(extra)}"
        sent |= _keys(rec)
    missing = allowed - sent
    assert not missing, f"docs/opentelemetry.md lists attributes pvp.{kind} never sends: {sorted(missing)}"


def test_the_documented_event_names_and_resource(monkeypatch):
    text = DOC.read_text()
    row = next(line for line in text.splitlines() if line.startswith("| `eventName` |"))
    names = set(re.findall(r"`(pvp\.[a-z_.]+)`", row))
    assert names == {"pvp." + k for k in otel_export.KINDS} | {"pvp.test"}
    monkeypatch.setattr(settings, "PUBLIC_BASE_URL", "https://provenza.example.com/")
    resource = otel_export.payload(1, [])["resourceLogs"][0]["resource"]
    assert _keys(resource) == {"service.name", "provenza.org.id", "provenza.url"}
    row = next(line for line in text.splitlines() if line.startswith("| resource |"))
    assert set(re.findall(r"`([a-z_.]+):?[^`]*`", row)) >= {"service.name", "provenza.org.id", "provenza.url"}
