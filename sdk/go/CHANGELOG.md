# Changelog

## v0.4.0 (2027-01-01)

- Approval vs state: `WithState(func(ctx, args) (any, error))` and
  `WithStateValue(v)` on `Call` and `Check`. The state is read right before
  the check, sent and its hash signed (`state_sha256`); a person approves the
  call in exactly that state, and the repeat runs only if it is the same. An
  error reading the state stops the call, also with `FailOpen`.
  `Check.State` and `Check.StateSHA256`; `MaxStateBytes`.
- What happens when the server is unreachable is chosen per tool:
  `Config.FailOpenTools` and `Config.FailClosedTools` (names, or `*`
  patterns such as `search.*`), and `WithFailOpen(bool)` on a call. A call's
  own setting decides first, then `FailClosedTools`, then `FailOpenTools`,
  then `Config.FailOpen`; closed wins over open. `Agent.RunsUnchecked(tool)`
  and `ToolPattern(pattern, name)` are exported.
- A call refused because the server was unreachable (fail closed) is written
  to the local signed audit log as `unavailable` (the hash of its arguments
  and why; no output, it did not run).

## v0.3.0 (2026-12-13)

- `Delegate`: a delegation that starts a chain is then bound to it - the
  agent signs which chain its first hop started (`chain.bind`), after
  checking the server named the hash of exactly what it signed; `bound` in
  the answer. An answer naming another first hop is an error.
- Needs a Provenza server with `chain.bind` (newer than 0.8.0). With an
  older server a delegation works as before and nothing is bound.

## v0.2.0 (2026-12-06)

- `Config.TraceContext`: the W3C `traceparent` of the caller's span, sent
  with each request so Provenza's decisions show inside the agent's own trace
  in its OpenTelemetry export (three lines with OpenTelemetry, in the
  README). Only a valid `traceparent` is sent; a hook that panics does not
  fail the call.

## v0.1.0 (2026-11-29)

First release. It has the same behaviour and the same bytes as the Python
and JS SDKs 0.1.

- `WithTask(ctx, id)` / `Agent.CurrentTask`: act for a task a person gave
  the agent, named in each signed request.
- `Agent.Attest`: workload attestation.
- `Agent.EgressSelfcheck`: is this host confined to the egress proxy?
- `Agent.Invoke`: HTTP tools called through Provenza.
- `DeniedError.ReasonCode` / `Check.ReasonCode`: the server's stable code for
  why (Provenza 0.6.0: `argument.max_exceeded`, `tool.not_allowed`,
  `approval.required`, ...; docs/pvp/reason-codes.md), and `Checked`, the
  argument rules the check checked with the values sent. Match on the code,
  not on the text.
- `Check.Permit` / `PermitHeaders`: the signed permit of an allowed check,
  for the tool.
- Every `Check` is signed by the agent: a nonce, the time and a signature
  over the request, which the server requires.
- `New`: enrollment with keys generated on the agent's side, stored in the
  shared identity file format. Optional hybrid Ed25519 + ML-DSA-65 keys,
  using `crypto/mldsa` from the Go standard library.
- `ProxyCheck` / `ProxyHeaders`: SDK mode of the egress proxy.
- `Call` (generic), `Check` / `Record`, `Delegate`, `WithChain`. The SDK
  fails closed by default. Standalone mode writes a signed local audit
  log, and `VerifyAuditLog` checks it. Unrecorded actions become signed
  gaps. `RecordBackground` keeps the order of records.
- The canonical form, hashes and signatures are byte-identical to the
  server's. Tests check them against the shared vectors and against the
  real server.
- `LLMGateway` and `MCPConnection` give the settings for Provenza's
  gateways.
- Standard library only.
