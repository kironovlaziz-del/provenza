# OpenTelemetry export

Provenza sends every PVP decision to your OpenTelemetry collector as an
OTLP log record: policy checks, recorded actions, LLM gateway calls,
delegations and incidents, and what the egress sensor saw and did on the
agents' hosts. They show up in the monitoring tools you already use:
Grafana, Datadog, Honeycomb, Elastic, Splunk, or anything an OpenTelemetry
Collector forwards to. When an agent sends its W3C trace context, its
decisions appear inside the agent's own trace, and each recorded action
names the signed evidence an auditor checks.

This copy is for monitoring. It is not signed. The record of what happened
is the [tamper-evident audit log](audit-proofs.md) and the PVP receipts.

## Switch it on

Settings → **SIEM & OpenTelemetry** → **OpenTelemetry** → **Set up**
(administrators):

1. **Collector endpoint**: the collector's OTLP/HTTP address, usually on
   port 4318. Provenza adds `/v1/logs` unless the address already ends with
   it.
2. **Header** (optional): for a collector or a service that needs a key,
   for example `Authorization: Bearer …`, `x-honeycomb-team: …` or
   `DD-API-KEY: …`. The value is stored encrypted and never shown again.
   With the same header name, leave the value empty to keep the stored one.
3. **Test and save**: the collector gets one test record (`pvp.test`)
   first. If it does not accept the record, nothing is saved and the page
   shows the collector's answer.

The export starts when it is switched on. Earlier events are not sent.
New decisions follow within about a minute: a worker runs every 30 seconds
and takes events at least 15 seconds old, so a transaction that is still
open is not skipped.

The page shows where the records go (**Outbound to**), when the last batch
was sent, how many records in total, and the last failure. **Send a test
record** tries the stored settings again.

API (administrators): `GET /api/v1/otel-export/`, `PUT /api/v1/otel-export/`
with `{"enabled", "endpoint", "header_name", "header_value"}`, and
`POST /api/v1/otel-export/test`. Each change is in the audit log, without
the header's value.

### Network

The endpoint is outbound traffic from the Provenza server to the host it
names, through the same SSRF guard as every other address an administrator
types in. Use HTTPS. Plain HTTP is accepted only for a host on your own
network that the operator lists in `OUTBOUND_PRIVATE_ALLOWLIST` (for
example `otel-collector.internal` or `10.0.0.0/8`). A collector on the
same host or network is refused unless it is listed there.

## A collector in front of everything

A minimal OpenTelemetry Collector that takes Provenza's records and passes
them on:

```yaml
receivers:
  otlp:
    protocols:
      http:
        endpoint: 0.0.0.0:4318
exporters:
  debug:
    verbosity: detailed     # replace with your backend's exporter
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [debug]
```

Then, in Provenza, the endpoint is `http://otel-collector.internal:4318`
with `OUTBOUND_PRIVATE_ALLOWLIST=otel-collector.internal`. A service that
takes OTLP/HTTP directly (Honeycomb or Grafana Cloud, for example) can be
the endpoint too, with its key as the header.

## What a record holds

Metadata only, the same as the live view of agent activity. A record never
holds the arguments of a call, prompts, outputs, the free-text reason of a
verdict or the details of an incident.

| | |
|---|---|
| resource | `service.name: provenza`, `provenza.org.id`, and `provenza.url` when `PUBLIC_BASE_URL` is set |
| scope | `provenza.pvp`, version `1` |
| `eventName` | `pvp.action.checked`, `pvp.action.recorded`, `pvp.llm.call`, `pvp.delegation.hop`, `pvp.incident.created`, `pvp.sensor.event`, `pvp.sensor.containment` (`pvp.test` for the test record) |
| `timeUnixNano` | when it happened: in Provenza, or for the sensor's events on the host, by the sensor's clock |
| `severityNumber` | INFO (9): allowed, completed, verified, observed by the sensor, processes thawed; WARN (13): denied, held for approval, an LLM call that did not complete, an unverified delegation, a medium incident, blocked by the sensor, processes frozen or killed; ERROR (17): a high or critical incident, an attempt to get around the sensor, processes that could not be stopped |
| `body` | one line, e.g. `PVP check: denied tool_call stripe.charge` |
| `traceId`, `spanId` | the agent's trace and span, when it sent them (below) |

Attributes: exactly these, and only for the events named (a test holds the
export to this table). `pvp.*` are PVP's own. `gen_ai.*` follow the [OpenTelemetry
GenAI semantic conventions](https://github.com/open-telemetry/semantic-conventions-genai),
so dashboards that know them read the records as they are. Those
conventions are still in development, and their names may change.

| attribute | events | |
|---|---|---|
| `pvp.event.type`, `pvp.event.id` | all | the kind of event and its id in Provenza |
| `gen_ai.agent.id`, `gen_ai.agent.name` | all | the agent (for a delegation, the one that delegated) |
| `pvp.chain.id` | checked, recorded, LLM, delegation, incident | the delegation chain, if any |
| `pvp.decision` | checked, recorded | `allowed`, `denied`, `pending_approval` |
| `pvp.reason.code` | checked, recorded | the stable reason code of the verdict ([reason codes](pvp/reason-codes.md)), e.g. `argument.max_exceeded` |
| `pvp.action.type`, `pvp.tool.name` | checked, recorded | `tool_call`, `api_request`, `egress`, … and the tool |
| `gen_ai.operation.name`, `gen_ai.tool.name` | checked, recorded | `execute_tool` and the tool, for tool calls |
| `pvp.policy.id` | checked, recorded | the policy that decided |
| `pvp.guards` | checked, recorded, LLM | the OWASP Agentic codes (ASI01–ASI10) the verdict names |
| `pvp.incident.type` | checked, incident | e.g. `policy_violation`, `capability_escalation` |
| `pvp.duration_ms` | recorded, LLM | how long the call took |
| `pvp.checked` | recorded | whether it was checked first |
| `pvp.check.id` | recorded | the check it was recorded against: the `pvp.event.id` of that `pvp.action.checked` record |
| `pvp.executed_by` | recorded | who made the call for the agent: `mcp_gateway`, `http_gateway`, `a2a_gateway`, `egress_proxy`; absent when the agent made it itself |
| `pvp.evidence.sha256` | recorded | the SHA-256 of the action's signed PVP evidence ([below](#from-a-trace-to-the-evidence)) |
| `gen_ai.operation.name`, `gen_ai.request.model` | LLM | `chat` and the model asked for |
| `gen_ai.usage.input_tokens`, `gen_ai.usage.output_tokens` | LLM | tokens |
| `pvp.llm.status`, `pvp.provider.id`, `pvp.flags` | LLM | `completed`, `denied`, `rate_limited`, … |
| `pvp.delegation.to_agent.id`, `.to_agent.name`, `.depth`, `.capabilities`, `.verified` | delegation | the hop |
| `pvp.incident.severity` | incident | `low` … `critical` |
| `pvp.sensor.id`, `pvp.sensor.name`, `host.name`, `pvp.workload.id` | sensor | the sensor, its host and the governed workload; `gen_ai.agent.*` is the workload's agent |
| `pvp.sensor.cgroup` | sensor | the workload's cgroup |
| `pvp.sensor.action`, `pvp.sensor.kind` | sensor event | `observed`, `alerted`, `blocked`; `connect`, `send`, `dns`, `write`, `exec`, or an attempt to get around the sensor (`cgroup_write`, `secret_read`, `signal_sensor`, …) |
| `pvp.sensor.target`, `process.executable.name`, `pvp.sensor.count`, `pvp.sensor.isolated` | sensor event | the destination, path or program; the process name; how many times; whether the workload was isolated |
| `server.address`, `server.port`, `network.peer.address`, `network.transport` | sensor event | for a connection |
| `file.path` | sensor event | for a write outside the agent's rules |
| `process.executable.path` | sensor event | for a program run outside the agent's rules |
| `pvp.containment.action`, `pvp.containment.processes` | containment | `frozen`, `killed`, `thawed`, `not_stopped`; how many processes |

## The agent's trace

An agent instrumented with OpenTelemetry sends a `traceparent` header
([W3C Trace Context](https://www.w3.org/TR/trace-context/)) with its
requests. Provenza keeps the trace id and the span id on the check, the
recorded action and the LLM gateway call of that request. The record then
carries them, and the decision shows inside the agent's trace, next to the
span of the tool call.

- **REST** (`/agents/actions/check`, `/agents/actions/record`) and the
  **LLM gateway**: the `traceparent` header. The SDKs send it for you: the
  Python and JS SDKs whenever OpenTelemetry's API is installed and a span is
  active, the Go SDK through `Config.TraceContext`
  ([Go SDK](../sdk/go/README.md#opentelemetry)).
- **MCP gateway**: `params._meta.traceparent` of the JSON-RPC request, where
  MCP clients carry it. It wins over the header.
- An action recorded without a trace context of its own takes the one of
  its check.

The trace context is correlation data sent by the caller. It never takes
part in a decision and is not part of the signed evidence. A value that is
not a valid `traceparent` is ignored. `tracestate` is not kept.

## From a trace to the evidence

The records are not signed. The signed record of an action is its PVP
evidence, sealed into the [audit log](audit-proofs.md). A `pvp.action.recorded`
record points to it:

1. `pvp.event.id` is the action's id: `GET /api/v1/pvp/receipts/{id}` returns
   its receipt, which `tools/provenza_audit.py receipt` checks offline.
2. `pvp.evidence.sha256` is the SHA-256 of the receipt's `action` in PVP's
   canonical form ([spec](pvp/spec.md), section 2): the leaf its seal commits
   to. The receipt is the one the record names when the two hashes match.

The other way, a receipt's evidence hash finds its record, and with it the
agent's trace. `pvp.check.id` joins the recorded action to the check before
it.

## The sensor's events

With the [egress sensor](egress-lockdown.md) on an agent's host, the export
also carries what the sensor saw and did for the agents' workloads:

- `pvp.sensor.event`: a connection, a write or a program outside the
  workload's rules, observed or refused, and every attempt to get around the
  sensor. The same events as the [SIEM feed](siem-export.md)'s violations:
  destination, path or program and the process name, never contents. The
  sample of allowed connections (the feed's `activity`) is not sent.
- `pvp.sensor.containment`: the sensor froze, killed or thawed a workload's
  processes, or could not stop them. The same events as the audit log's
  `processes_*` records, without the free-text reason of a stop that did not
  happen; its incident holds it.

The sensor dates its events when they happened on the host, and may send
some it kept while Provenza was out of reach. So `pvp.sensor.event` records
go out one run after the export first sees them, about half a minute later
than the other records; none is skipped for arriving late.

## Delivery

The database is the source. For each kind of event, the export keeps the
id of the last row sent. It moves only when the collector accepted the
batch.

| the collector answers | what happens |
|---|---|
| 2xx | sent; a partial success (`rejectedLogRecords`) is shown as the last failure |
| 429, 502, 503, 504, any other 4xx or 5xx, no answer | the events wait and go with the next run; the failure is shown |
| 400 (malformed), 413 (too large) | the batch is dropped, as the OTLP specification says, and the failure is shown |

At most 200 events of each kind go in one request, and at most 5 requests
per organization per run, so a collector that comes back after a long time
catches up without a burst. Events that retention (Settings → Retention)
deleted before they were sent are not sent.

Only one worker exports for an organization at a time. When an
administrator changes the settings while a run is in progress, that run
does not write its progress back. The next run then sends the same events
again, so a collector may see a few records twice.

## Not covered

- Spans. Provenza decides about an action at one moment; it does not run it.
  The decisions are log-based events, which OpenTelemetry recommends over
  span events.
- Metrics. The installation's own metrics are for Prometheus
  ([monitoring](monitoring.md)).
- The sensor's sample of allowed connections. It stays in the [SIEM feed](siem-export.md).
- Clients other than the SDKs: pass `traceparent` as a header where your
  client lets you.
