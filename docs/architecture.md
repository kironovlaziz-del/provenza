# Architecture

Who and what takes part in a Provenza installation, and what each of them
does. The message formats are in the [PVP specification](pvp/spec.md); what
is guaranteed and what is not is in the [security model](security-model.md).

## Components

| Component | Where it runs | What it does |
|---|---|---|
| **API server** (`backend/`) | the Provenza server | Holds the inventory, policies, approvals, incidents and the audit log; decides every agent check; serves the gateways (MCP, A2A, HTTP tools, LLM). FastAPI. |
| **Worker and scheduler** (`backend/`, Celery) | the Provenza server | Background work: audit checkpoints, their time-stamps and publication, sealing recorded actions, Shadow AI telemetry, the OpenTelemetry export, retention. |
| **Console** (`frontend/`) | the Provenza server, used in a browser | The web UI for people. Next.js. |
| **PostgreSQL, Redis** | the Provenza server, internal network only | Storage (the audit log is append-only, enforced by database triggers) and queues/rate limits. |
| **Egress proxy** (`proxy/`) | next to agents | The agents' only way out where egress lockdown is on: checks each outbound call against the signed policy, holds the credentials for allowed routes, and stops all traffic on its own if Provenza is unreachable for too long. |
| **Egress sensor** (`sensor/`) | Linux hosts that run agents | Enforces each agent's network, file and program rules in the kernel (cgroup BPF, BPF LSM); freezes or kills an agent's processes on a stop. |
| **Endpoint agent** (`agent/`) | employees' computers | Reports which AI tools and services a computer uses (Shadow AI discovery). |
| **Browser extension** (`extension/`) | employees' browsers | Reports which AI sites are used; can block them by policy. |
| **SDKs** (`sdk/python`, `sdk/js`, `sdk/go`) | inside an agent | Sign and send the agent's checks and records; verify evidence. |
| **Offline verifier** (`tools/provenza_audit.py`, and [`provenza-verify.html`](offline-verifier.md) in a browser) | anywhere | Checks an exported audit log, a proof or a Proof of Authority without trusting the server. |

## Actors

**People** sign in to the console (password with two-factor sign-in, or the
organization's identity provider) and act within their role:

| Role | May do |
|---|---|
| `admin` | Everything in the organization: users, policies, agents, integrations, settings. Signs policy releases with a passkey; a signed policy is loosened only by a new release signed by as many admins as its quorum requires. |
| `approver` | Approves or refuses agent actions held for a person, gives agents tasks, and stops an agent or a team, each signed with a passkey. |
| `user` | Uses the AI the organization governs. |
| `auditor` | Reads what admins and approvers read; changes nothing. |
| `compliance` | Like an auditor, and confirms compliance requirements. |

**Agents** act under an owner (a person) with their own Ed25519 key (and
optionally a post-quantum ML-DSA-65 key). They ask before acting
(`action.request` → `action.check`), record what they did
(`action.record`), and may delegate a narrower part of their authority to
another agent (`delegation`).

**Machines** have their own keys, never a person's session: egress proxies,
egress sensors, endpoint agents and SIEM readers.

**Outside services** Provenza talks to, each one switched on by an admin:
Sigstore Rekor and an S3 bucket with Object Lock (publication of audit
checkpoints), an RFC 3161 time-stamp authority, the organization's identity
provider (OpenID Connect, SCIM), notification channels (email, webhooks),
an OpenTelemetry collector and SIEM, and the AI providers that agents and
people reach through the gateways.

## Main actions

1. **Discover.** Endpoint agents, the browser extension, network discovery
   and imported DNS/proxy logs report AI use; Provenza matches it against
   its catalog and the inventory ([shadow-ai.md](shadow-ai.md)).
2. **Decide.** Admins write policies (organization → team → agent, lower
   levels only tighten) and sign a release with their passkeys; the
   enforcement points follow only the signed release
   ([policies.md](policies.md)).
3. **Check and act.** Before an action an agent asks; the answer is allow,
   refuse or hold for a person. A held action waits for an approver. The
   gateways, the egress proxy and the sensor refuse what the policy does not
   allow, whatever the agent reports ([pvp/spec.md](pvp/spec.md)).
4. **Record and prove.** Every check, record and change goes into a
   hash-chained audit log; checkpoints are signed, time-stamped and
   published outside the server, and anyone can verify them offline
   ([audit-proofs.md](audit-proofs.md),
   [proof-of-authority.md](proof-of-authority.md)).
5. **Stop.** An admin stops an agent, a team, all agents or all AI traffic;
   an agent that keeps reaching past its limits is quarantined on its own
   ([kill-switch.md](kill-switch.md), [containment.md](containment.md)).
