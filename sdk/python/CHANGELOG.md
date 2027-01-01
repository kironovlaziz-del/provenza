# Changelog

## 0.7.0 (2027-01-01)

- Approval vs state: `@agent.tool(state=fn)`, and `state=` on `call()` /
  `acall()` (a function of the arguments, or the state itself) and on
  `check()` / `acheck()`. The state is read right before each check, sent and
  its hash signed (`state_sha256`); a person approves the call in exactly
  that state, and the repeat runs only if it is the same. A state function
  may be async for async tools; an error reading the state stops the call.
  `Check.state` and `Check.state_sha256`. `PermitVerifier.verify(...,
  state=...)` refuses a permit for another state (`permit.state_changed`);
  `Permit.state_sha256`.
- What happens when the server is unreachable is chosen per tool:
  `fail_open_tools=[...]` and `fail_closed_tools=[...]` on the agent (names,
  or `*` patterns such as `search.*`), and `fail_open=True/False` on
  `@agent.tool(...)` or `call()` / `acall()`. The tool's own setting decides
  first, then `fail_closed_tools`, then `fail_open_tools`, then the agent's
  `fail_open`; closed wins over open. `agent.runs_unchecked(spec)` tells
  which way a tool goes.
- A call refused because the server was unreachable (fail closed) is written
  to the local signed audit log as `unavailable` (the hash of its arguments
  and why; no output, it did not run).
- `python -m provenza.audit_log` reports an intact log with its number of
  entries (`intact (3 entries)`), so an empty log does not pass for a full
  check. The command itself came in 0.6.0 (`PATH --agent NAME` or
  `--public-key KEY`).
- The audit log's format description lists every `status`: `recorded`,
  `denied`, `unchecked`, `unrecorded`.

## 0.6.0 (2026-12-13)

- `delegate()` / `adelegate()`: a delegation that starts a chain is then bound to it - the agent
  signs which chain its first hop started (`chain.bind`), after checking the
  server named the hash of exactly what it signed; `bound` in the answer. An
  answer naming another first hop is an error.
- Needs a Provenza server with `chain.bind` (newer than 0.8.0). With an
  older server a delegation works as before and nothing is bound.

## 0.5.0 (2026-12-06)

- With `opentelemetry-api` installed and a span active, each request to
  Provenza carries the span's W3C `traceparent`, so Provenza's decisions show
  inside the agent's own trace in its OpenTelemetry export. Only
  `traceparent`; never `tracestate` or baggage. Nothing changes without
  OpenTelemetry.

## 0.4.0 (2026-11-29)

- The server's stable reason code (Provenza 0.6.0,
  [reason codes](../../docs/pvp/reason-codes.md)): `ProvenzaDenied` and
  `ProvenzaApprovalRequired` carry `reason_code` (`argument.max_exceeded`,
  `tool.not_allowed`, `approval.required`, ...) and `checked`, the argument
  rules the check checked with the values sent; so does `Check` from
  `agent.check()`. Match on the code, not on the text. Both are `None` with
  a server older than 0.6.0 and for refusals made by the SDK itself
  (standalone mode).

## 0.3.1 (2026-11-24)

- `provenza-mcp` started without `PROVENZA_URL` lists one tool of its own,
  `provenza_status` (read-only, no arguments, no network): it answers that
  the gateway is not connected and what to set to connect it. Before, the
  list was empty, so a client or an MCP directory that starts the server
  unconfigured found nothing to show or evaluate. Once connected, the tool
  is gone: the client sees only the tools an administrator approved.

## 0.3.0 (2026-11-22)

- **LangGraph** (`provenza.integrations.langgraph`, extra `langgraph`): the
  tools of a LangGraph agent - a `ToolNode`, LangChain's `create_agent` - are
  governed, and a call that policy holds for a person pauses the graph with
  `interrupt()` instead of failing. `resume_command(agent, result)` waits for
  the decision and returns the `Command` that resumes it: approved, the call
  runs once; denied or expired, the model is told and nothing ran.
- **OpenAI Agents SDK** (`provenza.integrations.openai_agents`, extra
  `openai-agents`): `govern_tools` governs function tools, keeping every
  other setting of the tool; `gateway_model(agent, "gpt-4o-mini")` sends the
  model calls through Provenza's LLM gateway. Hosted tools are refused with
  a `TypeError` rather than passed through ungoverned.
- Every tool wrapper (LangChain, LangGraph, OpenAI Agents SDK, AutoGen,
  CrewAI) takes `approval=` for a call held for a person: `"refuse"` (the
  default, as before) or `"wait"` - wait for the decision, then make the same
  call once more, which the server lets through once if it was approved.

## 0.2.2 (2026-11-17)

- `uvx provenza` starts the MCP gateway (`provenza-mcp` under the package's
  own name), which is what the MCP Registry's install runs. Before this, only
  `uvx --from provenza provenza-mcp` worked: `uvx provenza-mcp` looks for a
  package of that name.
- `agent.task(mandate_id)`: calls inside name the task a person gave the
  agent (signed in each request; Provenza refuses a call outside it), and
  `agent.current_task()` / `acurrent_task()` read the one in force.
- `PermitMiddleware` reads a form body (`application/x-www-form-urlencoded`)
  into its fields as the input - what an HTTP tool set to send a form was
  called with; `provenza.permit.form_input(body)` for other frameworks. A
  field given twice is refused (`permit.body_not_form`).

## 0.2.1 (2026-10-26)

- `provenza-mcp` without `PROVENZA_URL` still speaks MCP (initialize, ping,
  an empty tools list) and answers a tool call with how to connect it,
  instead of exiting - for clients and directories that start it unconfigured.

## 0.2.0 (2026-10-26)

- `provenza-mcp`: Provenza's MCP gateway over stdio, for MCP clients that
  start servers as a local command (`uvx provenza-mcp`). The agent enrolls on
  the first start with `PROVENZA_TOKEN`; afterwards every message goes to the
  organization's gateway as this agent - approved tools only, every call
  checked and recorded.
- `agent.attest(token)` / `aattest`, and `provenza.attest` token sources: a
  file (Kubernetes), GitHub Actions, the Google Cloud metadata server, Azure
  managed identity.
- `agent.egress_selfcheck()` / `aegress_selfcheck()`: is this host confined to
  the egress proxy? Signed report; the server also watches a beacon.
- `agent.invoke` / `ainvoke` / `http_tools()`: HTTP tools registered in
  Provenza, called through it with a signed request; the agent holds no
  credential.
- `provenza.permit`: tools verify the signed permit of an allowed check
  (`PermitVerifier`, ASGI `PermitMiddleware`, `require_permit`); the agent
  sends `check.permit_headers`.
- Every `check` is signed by the agent: a nonce, the time and a signature
  over the request (Ed25519, plus ML-DSA-65 for hybrid keys). The server
  now refuses unsigned checks from agents.
- `provenza.auto.instrument(agent)`: direct calls to AI providers (httpx
  sync and async, requests) become governed "egress" actions, decided by
  the server against the organization's AI domain catalog. A refusal is an
  HTTP 403 that provider SDKs do not retry. Only hashes of request bodies
  are recorded, never prompts.
- `agent.proxy_check` / `aproxy_check`: SDK mode of the egress proxy. The
  agent checks a request itself and sends `check.proxy_headers`.
- `agent.call(..., output_of=...)` chooses what is recorded of a result.

## 0.1.0 (2026-10-11)

First release.

- `Agent`: enrollment with a one-time token, with keys generated on the
  agent's side. The identity is stored in a file (mode 600, the format of
  `tools/provenza_sign.py`) or in the OS keychain (`[keychain]`). Hybrid
  Ed25519 + ML-DSA-65 keys are available with `[pq]`.
- `@agent.tool` (sync and async), `agent.call` / `acall`, `check` /
  `record`, `delegate` / `adelegate`, and `agent.chain(...)`.
- Connected mode is fail-closed by default (`fail_open=True` to opt out).
  Standalone mode writes a local, signed, hash-chained audit log, which
  `audit_log.verify()` checks.
- An action that ran but could not be recorded on the server becomes a
  signed gap in the local log. `record_mode="background"` keeps one
  round-trip on the hot path.
- Integrations: OpenAI (through the LLM gateway), MCP (connection to the
  MCP gateway), LangChain, AutoGen and CrewAI. Each is an optional extra.
