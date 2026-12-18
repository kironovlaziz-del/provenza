# Provenza JS/TS SDK

Governed, signed and auditable actions for AI agents in Node.js.

```bash
npm install provenza       # Node >= 20.19
```

```ts
import { Agent } from "provenza";

const agent = await Agent.create({ name: "support-bot" });   // reads PROVENZA_URL and PROVENZA_TOKEN

const openTickets = agent.tool("zendesk.read", async ({ status }: { status: string }) =>
  zendesk.tickets.list({ status }));

await openTickets({ status: "open" });   // checked by Provenza, run, recorded and signed
```

It behaves the same as the [Python SDK](../python/README.md), and speaks
the same bytes: an identity file, a signature or a local audit log made by
one is accepted by the other and by the server. The repository's tests
check this against the real server.

## What happens on a call

In **connected** mode (when `PROVENZA_URL` is set):

1. The server checks the call: the agent's rights, policies, the Tool
   Registry, behaviour, and the breaker.
2. The tool runs only if the call is allowed. Otherwise:
   - a denied call rejects with `ProvenzaDenied`;
   - a call that needs a human decision rejects with `ProvenzaApprovalRequired`.

   Both carry `reasonCode`, the server's stable code for why
   (`argument.max_exceeded`, `tool.not_allowed`, `approval.required`, ...;
   [the list](https://github.com/kironovlaziz-del/provenza/blob/main/docs/pvp/reason-codes.md)),
   and `checked`, the argument rules that applied. Match on the code, not
   on the text.

   In both cases the attempt is recorded. Once a person approves the held
   call, make exactly the same call again: it runs once, within an hour
   (`await agent.waitForApproval(err.actionId)` waits for the decision).
3. The result is recorded and signed with the agent's key.

The SDK **fails closed**: if the server cannot be reached, the tool does
not run, the call rejects with `ProvenzaUnavailable`, and the refusal goes
into the local signed audit log as `unavailable`. You choose per tool which
ones may run anyway (logged locally as `unchecked`):

```ts
const agent = await Agent.create({ name: "support-bot",
  failOpenTools: ["search.*", "docs.read"],       // harmless reads may run unchecked
  failClosedTools: ["*.delete", "payments.*"] }); // these never do
const status = agent.tool({ name: "status.page", failOpen: true }, fetchStatus);  // or on the tool
await agent.call("crm.update", args, fn, { failOpen: false });                   // or on one call
```

The tool's or call's own `failOpen` decides first; then a match in
`failClosedTools` refuses; then a match in `failOpenTools` runs; then the
agent's `failOpen` (default `false`). `*` in a name matches any run of
characters. Closed wins over open: a tool in both lists is refused.

In **standalone** mode (no server), calls go to a local, signed,
hash-chained audit log. Only hashes of arguments and results are written,
never the content. You can restrict which tools run with `allowedTools`.

Tools take **one arguments object**: it is what policies and argument
rules inspect.

## Approved in the state the person saw

A call that waits for a person can come with the state it depends on, read
right before the check from its arguments. The person approves it in that
state; the approved call runs only if it is still the same, and otherwise
waits for a person again (reason code `approval.state_changed`):

```ts
const payInvoice = agent.tool({ name: "pay_invoice",
  state: async (args) => ({ invoice_status: await ledger.status(args.invoice) }) }, pay);
await agent.call("crm.update", args, fn, { state: { version: record.version } });   // or the state itself
```

The state is a JSON object of at most 4 KB; its hash is signed with the
request. If the state cannot be read, the call does not run. A tool that
reads the state itself passes it to `verify(token, { tool, input, state })`.

## Identity

An admin issues a one-time enrollment token in Provenza (**Agents → New
agent**). The keys are generated on the agent's side:

```bash
export PROVENZA_URL=https://provenza.example.com
export PROVENZA_TOKEN=pvz_enr_...
```

The identity is stored in `~/.config/provenza/agents/<name>.json` (mode
600, the Python SDK's format). It is refused if other users can read it,
and never sent to a server other than the one it was enrolled with.

`Agent.create({ hybrid: true })` adds an ML-DSA-65 (post-quantum) key next
to Ed25519; this uses `@noble/post-quantum`.

Node has no OS keychain in its standard library, so keep the file on an
encrypted volume.

## More

```ts
await agent.withChain(chainId, () => openTickets({ status: "open" }));
const task = await agent.currentTask();           // the task a person gave this agent, signed
if (task) await agent.withTask(task.id, () => openTickets({ status: "open" }));
await agent.delegate(otherAgentId, "summarize Q3", ["read"], { tools: ["db.read"], expiresIn: 600 });
await agent.call("files.delete", { path }, () => fs.rm(path));          // govern any single call

const check = await agent.check("files.delete", { path });             // or by hand
if (check.decision === "allowed") { await fs.rm(path); await agent.record(check, { deleted: true }); }
```

With `recordMode: "background"`, the tool returns after one round-trip and
the records follow; `flush()` waits for them. Refusals are always recorded
before the rejection.

If a call ran but could not be recorded on the server, the result still
stands. A signed gap is written to the local log, and a process warning
`PROVENZA_UNRECORDED` is emitted.

## OpenTelemetry

With `@opentelemetry/api` installed (an optional peer dependency) and a span
active, each request to Provenza carries that span's W3C `traceparent`.
Provenza keeps it with the check and the recorded action, so the decisions
show inside your agent's own trace in its
[OpenTelemetry export](../../docs/opentelemetry.md). Nothing to set up. Only
`traceparent` is sent, never `tracestate` or baggage, and it takes no part
in a decision or a signature.

## Auto-instrumentation

```ts
import { instrument } from "provenza/auto";
await instrument(agent);
```

Every **direct** call from this process to an AI provider through the
global `fetch` becomes a governed action. That covers the OpenAI,
Anthropic and Google SDKs, LangChain.js provider clients, and plain
`fetch`. The provider hosts come from your organization's AI domain
catalog, and the **server** decides each call:

- a domain **blocked** in the catalog is refused, with an incident;
- an allowed or not-yet-classified domain is sent, unless a policy refuses it.

Only the host, method, path (without the query string), and the hash and
size of the body are recorded. The prompt is never recorded.

A refusal comes back as a `Response`: 403 with an OpenAI-style error body
and `x-should-retry: false`. Provider SDKs therefore raise their usual
permission error with Provenza's reason and do not retry. With the server
unreachable, nothing is sent (503). `uninstrument()` restores `fetch`.

Clients that do not use the global `fetch` (`node:http`, axios, got) are
not covered.

## LangChain.js

```ts
// npm install @langchain/core
import { governTools } from "provenza/integrations/langchain";
const tools = governTools(agent, [search, readFile], { prefix: "kb." });
```

Each tool keeps its name, description and schema. A refusal reaches the
model as the tool's answer ("Refused by Provenza: …"), and nothing ran.
Pass `{ refusal: "error" }` to throw instead. `@langchain/core` is an
optional peer dependency: it is installed only if you use it.

## Provenza's gateways

```ts
import OpenAI from "openai";
import { gatewayOptions } from "provenza/integrations/openai";
const client = new OpenAI(gatewayOptions(agent));     // the LLM gateway, with the agent's own key

import { connection } from "provenza/integrations/mcp";
const { url, headers } = connection(agent);           // point any MCP client at Provenza
```

## Egress proxy

Behind a Provenza egress proxy (`proxy/` in the repository), the agent can
send its key and let the proxy check each request. Or it can check a
request itself and send the check id:

```ts
import { proxyHeaders } from "provenza";

const chk = await agent.proxyCheck("stripe", "POST", "/v1/charges", { body });
await fetch("http://127.0.0.1:8443/stripe/v1/charges", { method: "POST", body, headers: proxyHeaders(chk) });
```

`path`, `query` and `body` must be exactly what goes on the wire; the proxy
refuses any other request under that check, and records it itself.

`await agent.proxyRequestHeaders(...)` (same arguments) returns the headers
to send: the check's, or, while Provenza is unreachable, only the agent's
signed request - a proxy that enforces the signed policy judges it by the
signed release alone until its local kill switch stops it, and Provenza
records it when it is back (docs/pvp/edge.md, section 6).

## HTTP tools through Provenza

An API registered in Provenza (**Gateways → HTTP tools**) is called through
Provenza, and the agent never holds its key. A tool that takes a credential
is called through the egress proxy, which holds it (`egressProxy` or
`PROVENZA_EGRESS_PROXY`):

```ts
const agent = await Agent.create({ name: "billing-bot", egressProxy: "http://127.0.0.1:8443" });
const out = await agent.invoke("crm.set_tier", { id: "42", tier: "gold" });   // ProvenzaDenied on a refusal
const tools = await agent.httpTools();   // names, descriptions and input schemas, for the model
```

Through a proxy the HTTP request itself is signed too (`X-Provenza-Request`),
which a proxy in enforce mode requires on every path. For clients that cannot
sign, run the proxy's agent mode next to the agent (`provenza-proxy
-agent-identity …`, `proxy/README.md`); it reads the same identity file.

## Egress self-check

Is this host confined to the Provenza egress proxy, its only way out? Run
the check at start-up and then periodically. With **Require confined egress**
on, an agent acts only while its latest check is `confined`. See
`docs/egress-lockdown.md`.

```ts
await agent.egressSelfcheck();     // { verdict: "confined" | "open", ... }
```

## Permits for tools

An allowed check carries a permit signed by the organization. The agent
sends it with the call, and the tool runs nothing without a valid one:

```ts
import { permitHeaders, permitMiddleware, PermitVerifier, withPermit } from "provenza";

// the agent
const chk = await agent.check("crm.update", payload);
await fetch(url, { method: "POST", body: JSON.stringify(payload), headers: permitHeaders(chk) });

// the tool
const verifier = new PermitVerifier("https://provenza.example.com", "provenza");
app.post("/update", express.json(), permitMiddleware(verifier, { tool: "crm.update" }), handler);
export const POST = withPermit(verifier, "crm.update", async (request, permit, input) => Response.json({ ok: true }));
```

The verifier checks the signature against the organization's JWKS, the
tool, the hash of the JSON body (it must be the checked input) and the
expiry, then redeems the permit with Provenza: once, across every replica.

## What this is, and what it is not

The SDK runs inside the agent's process. It is the agent's honest record
and cooperative enforcement: code in the same process could act around
it. Enforcement that does not depend on the agent's code comes from the
gateways, which hold the credentials so the agent never has them.

Verify a local audit log with `verifyAuditLog(path, publicKey)`.
