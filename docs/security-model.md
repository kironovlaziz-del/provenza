# Security model

What Provenza protects, how, and where its guarantees stop. The argument
that these hold - threat model, trust boundaries, design principles, common
weaknesses - is the [assurance case](assurance-case.md); what Provenza does
not cover at all is collected in [limits](limits.md).

## Data and access

- **No prompt stored.** The LLM gateway records metadata only (agent,
  model, outcome, tokens, time); the prompt and the answer are passed
  through and never stored. What agents send with their actions (tool
  arguments and outputs) is erased after the retention period set under
  Settings → Data retention, and only an admin sees it, on an explicit
  request that is written to the audit log.
- **Credentials.** An AI provider's API key, and the credentials of egress
  routes, MCP servers, A2A peers and HTTP tools, are sealed in the
  administrator's browser to the egress proxies' own keys: the server stores
  envelopes it cannot open, and the proxies use them
  ([pvp/edge.md](pvp/edge.md), §4.1). The API never returns a credential.
  Secrets the server must use itself, such as the passwords of connected
  directories, are encrypted at rest with Fernet (`ENCRYPTION_KEY`).
- **Machine vs. user auth.** Collectors (the endpoint agent and the
  browser extension) authenticate with an `X-Ingestion-Key` tied to an
  Ingestion Source, never with a user's JWT. Keys are stored hashed
  (SHA-256) and shown once, at creation.
- **Identity provider.** Sign-in uses OpenID Connect (code + PKCE, a
  verified `id_token`, accounts bound to the provider's subject). SCIM
  switches people off, and with them their sessions and their agents'
  keys ([identity provider](identity-provider.md)).
- **Explicit connect only.** Network discovery is read-only. Connecting
  to a discovered AD, DNS or firewall requires an admin to supply
  credentials for that specific service. There is no anonymous
  auto-attach and no ARP spoofing: ARP discovery sends requests only,
  never forged replies.
- **Least-privilege agent.** The endpoint agent runs as an unprivileged
  user. ARP and DHCP discovery need the single `CAP_NET_RAW` capability,
  which the agent probes at runtime ([Shadow AI](shadow-ai.md)). On the
  Provenza host the installer runs it as root with every capability dropped
  but `CAP_DAC_READ_SEARCH` (other users' model directories) and
  `CAP_NET_RAW`, on a read-only system (`deploy/edge/provenza-agent.service`).
- **Extension privacy.** The browser extension reports only *that*
  sensitive data was detected (type and label), never any fragment of the
  value, and it does not send full page URLs.
- **Network isolation.** In the production stack (`deploy/`), Postgres and
  Redis sit on an internal container network and only Caddy publishes ports
  (80/443). In a manual setup, the backend (8000) and the frontend (3000)
  bind to `127.0.0.1`. Forwarding headers are trusted only from
  `TRUSTED_PROXIES`.
- **Outbound calls.** URLs that admins configure (AI providers, Vault,
  webhooks, identity providers, time-stamp authorities, OpenTelemetry
  collectors) cannot reach
  private or internal addresses unless those addresses are listed in
  `OUTBOUND_PRIVATE_ALLOWLIST`. The check is made at connect time, so a
  host name that resolves to an internal address is refused too.
- **Audit trail.** Every change writes a row to `ai_audit_logs`. A trigger
  refuses `UPDATE` and `DELETE`. Records are hash-chained and covered by
  signed Merkle checkpoints, optionally time-stamped by an RFC 3161
  authority, so a change is detectable by anyone who kept an earlier
  checkpoint ([audit proofs](audit-proofs.md)).
- **Keys you can recognise.** An agent's API key (`X-Agent-Key`) starts with
  `pvz_agent_`, followed by 43 random URL-safe characters (256 bits).
  Sensor, proxy, enrollment and SCIM tokens start with `pvz_sensor_`,
  `pvz_proxy_`, `pvz_enr_` and `pvz_scim_`, export keys with `pvx_`.
  Provenza stores their SHA-256, never the key itself. Keys made before the prefix existed keep
  working; the next rotation gives the agent a prefixed one. See
  [Finding a leaked key](#finding-a-leaked-key).

## Finding a leaked key

The prefix lets a secret scanner tell a Provenza key from random text. With
[gitleaks](https://github.com/gitleaks/gitleaks), add to `.gitleaks.toml`:

```toml
[extend]
useDefault = true

[[rules]]
id = "provenza-key"
description = "Provenza agent key or token"
regex = '''\b(?:pvz_(?:agent|sensor|proxy|enr|scim)_|pvx_)[A-Za-z0-9_-]{20,}'''
keywords = ["pvz_", "pvx_"]
```

GitHub's secret scanning takes the same expression as a custom pattern, on
the plans that offer custom patterns (an organization's repositories with
GitHub Secret Protection). The browser extension flags a Provenza key pasted
into an AI chat, like any other key.

A key that leaked is replaced on the **Agent identity** page: **Revoke**
refuses it at once, **Rotate** issues a new one (the old one keeps working
only for the organization's grace period).

## Agent governance: guarantees

These apply to agents with a signing key. The agent makes its keys itself
(enrollment); only keys registered by older versions may have been made by
the server, and they are labelled so.

- **Agent-held keys.** The agent generates its Ed25519 key pair and
  registers only the public key. The server never sees the private key and
  cannot sign as the agent. Keys can be replaced. Every key is kept with
  the period it was current, and each signed record keeps the key that
  verified it, so old records stay verifiable.
- **Signed delegations.** A delegation from an agent with a registered key
  must be signed over `{from_agent_id, to_agent_id, task,
  delegated_capabilities, chain_id, expires_in, nonce, issued_at}` in a
  fixed canonical form ([spec](agent-signing.md)). Unsigned or tampered
  requests are rejected. The exact signed text is stored on the hop, so
  anyone can re-verify it offline. The hop that starts a chain is signed
  before the chain has an id; the root agent then signs which chain it
  started (`chain.bind`, with the hop's SHA-256), so that link too can be
  checked without the server's word.
- **No replay.** Each delegation nonce is single-use per agent (enforced
  by a database unique constraint). Requests older than 5 minutes are
  rejected, and the TTL counts from the signed `issued_at`, so a late
  resend cannot extend a delegation.
- **Capabilities only narrow.** A hop may delegate only a subset of what
  the delegating agent holds in that chain. A superset is rejected and
  raised as a `capability_escalation` incident. Depth and TTL are bounded
  the same way: a child delegation cannot outlive its parent.
- **What was checked is what gets recorded.** `/actions/check` issues a
  single-use `check_id` (valid for 5 minutes) bound to the agent, the
  chain, the tool and a SHA-256 of the input. `/actions/record` must
  present it for exactly that action and be signed by the agent. A
  mismatch is rejected and raised as an `action_mismatch` incident. The
  stored verdict is the one from check time.
- **Post-quantum hybrid (optional, can be required).** A hybrid key pairs
  Ed25519 with ML-DSA-65 (FIPS 204). Every record carries both signatures
  over the same bytes and is valid only if both verify, so a forgery
  needs both schemes broken. That includes a future quantum computer,
  which would break Ed25519 alone. One fingerprint covers both keys. An
  organization can require hybrid keys for all signing agents.
- **Offline-verifiable history.** Hops and recorded actions keep the exact
  signed payload, the signature and the signer key. The browser check and
  `tools/provenza_sign.py verify` recompute the key fingerprint
  themselves. Matching it against the fingerprint the agent's owner holds
  is what removes the server from the trust chain.

## Agent governance: limitations

What this does **not** do:

- **Tool calls are reported by the agent - unless the network says
  otherwise.** Model calls that go through the LLM gateway are enforced
  there. Tool calls are seen only when the agent reports them: an agent, or
  a compromised host, that calls its tools directly without
  `/actions/check` and `/actions/record` is invisible to Provenza. Three
  things close this gap where they are deployed: [egress
  lockdown](egress-lockdown.md) leaves an agent one way out, through the
  Provenza egress proxy; the [egress sensor](../sensor/README.md) enforces
  the agent's egress policy in the kernel (cgroup BPF), so a direct call to
  a destination that is not allowed fails and is reported; and the signed
  policy's *enforce* mode makes the proxy the only place an action runs,
  signed by the agent ([pvp/edge.md](pvp/edge.md), §4.2).
- **Server-generated keys are not evidence.** Older versions could generate
  an agent's key pair on the server. Such keys are labelled
  (`key_origin: "server"`) in the UI and in evidence files: the server had
  the private key at that moment. Re-enroll those agents with their own keys
  where independence from the server matters.
- **The fingerprint check is yours to do.** A valid signature proves the
  record matches the key. That the key belongs to the agent is
  established by comparing fingerprints with its owner, outside Provenza.
- **Keyless agents cannot act.** An agent without its own signing key is
  refused (`agent.key_required`); the server never generates one.

## Security assessment

The risks most likely to matter, or most damaging if they happen, in a
Provenza installation, and what limits each one. Reviewed with the code
review of December 2026; findings are fixed through
[issues](https://github.com/kironovlaziz-del/provenza/issues) and
[advisories](https://github.com/kironovlaziz-del/provenza/security/advisories).

| Risk | What limits it | What the operator does |
|---|---|---|
| **A stolen admin password or session** - the most likely way in | Two-factor sign-in; a session ends after 30 minutes without activity and 8 hours after it began; a signed policy is loosened only by a new release signed with admins' passkeys; every change is in the published audit log | Require two-factor sign-in, give each admin two passkeys, set the release quorum to 2 or more |
| **A compromised Provenza server** - the most damaging | The egress proxy and sensor follow only the passkey-signed release, so the server cannot loosen them; agents hold their own keys; audit checkpoints are published outside the server (Sigstore Rekor, S3 Object Lock), so a rewritten log is detected by anyone who checks | Keep publication on, verify offline with `tools/provenza_audit.py`, pin the release fingerprint on the proxies |
| **An agent acting where Provenza cannot see** | Egress lockdown leaves an agent one way out, through the proxy; the sensor enforces network, file and program rules in the kernel on Linux | Turn on lockdown and the sensor for agents that matter; agents on hosts without the sensor (Windows, macOS) are governed only through the gateways and SDKs |
| **A stolen agent key** | Each agent has its own key; a key can be revoked; repeated refusals quarantine the agent; a kill switch stops it; keys start with `pvz_agent_`, so a secret scanner finds a leaked one | Keep keys in the OS keychain where possible; scan repositories for `pvz_` keys; rotate on suspicion |
| **Untrusted content steering an agent** (prompt injection) | Provenza does not read prompts, so it limits what a steered agent can do: tool allow-lists, argument rules, approvals for risky actions, hidden-text checks on tool definitions | Put risky tools behind approval and argument rules |
| **A stop that did not reach** - an agent still running after Stop, or a server that says it stopped it | Each enforcement point (egress proxy, sensor) acknowledges a stop with its own key, generated on its host and listed in the passkey-signed policy; the stop's receipt, sealed in the audit log, lists who acknowledged and who was not reached within 60 seconds ([kill-switch.md](kill-switch.md#the-stop-receipt)) | Check a stop's receipt with `tools/provenza_audit.py stop --require-all`, and that it still holds with a nonce of your own (`stop-check`); sign a release after enrolling a sensor so its key is anchored |
| **Provenza unreachable** | The proxy keeps to the last signed release for a set time, then refuses everything until admins lift its local kill switch | Choose the offline time to match how long agents may run unsupervised |
| **A compromised dependency or build** | Pinned dependencies, vulnerability checks and CodeQL in CI ([dependencies.md](dependencies.md)); releases are built in CI and signed with build provenance | Verify a release before installing it ([releases.md](releases.md)) |

Report vulnerabilities privately, as described in [SECURITY.md](../SECURITY.md).
