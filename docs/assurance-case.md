# Assurance case

Why Provenza's security requirements can be believed to hold: what it
defends against, where trust changes hands, which design principles it
follows, and how the common kinds of implementation weakness are countered.
Each argument points to the code, tests or documents that carry it. Where
the guarantees stop is in [limits](limits.md); the risks an operator should
weigh, and what to do about each, are in the [security
model](security-model.md#security-assessment).

## The claim

In an installation run as [self-hosting](self-hosting.md) describes:

- an agent can do only what the organization's signed policy allows, at the
  points where Provenza enforces it (the gateways, the egress proxy, the
  egress sensor);
- every decision and change is recorded, and a record that was altered or
  removed afterwards is detected by anyone who checks the published
  checkpoints;
- people and machines reach only their own organization's data, with the
  rights of their role or key.

## Threat model

| Who | What they want | What stands in the way |
|---|---|---|
| **An outside attacker** on the network | sign in, read data, run actions | HTTPS only (Caddy), two-factor sign-in, login throttling, short sessions, no service but Caddy reachable from outside |
| **Someone with a stolen admin session or password** | loosen the policy, hide what they did | a signed policy is loosened only by a release signed with admins' passkeys up to the quorum; every change is in the audit log, published outside the server |
| **A misbehaving or steered agent** (bug, prompt injection, stolen key) | act beyond its rights, act unseen | allow-lists and argument rules checked before acting, approvals for risky actions, single-use signed checks, narrowing-only delegation, egress lockdown and the kernel sensor, automatic quarantine, kill switch |
| **A compromised Provenza server or application** | change records, loosen enforcement, sign as an agent | append-only audit tables under a database role that can only insert, checkpoints published to Sigstore Rekor and S3; the proxy and the sensor follow only the passkey-signed release; agents hold their own keys |
| **A compromised dependency or build** | ship altered code | pinned dependencies, vulnerability checks and static analysis in CI, releases built at SLSA Build Level 3 with signed provenance ([releases](releases.md)) |

Out of scope, as no software can control it: root on the Provenza server or
on an agent's host, and the PostgreSQL superuser ([limits](limits.md)).

## Trust boundaries

Data crosses these boundaries, and each one is checked where it is crossed:

1. **Browser → API.** Every request carries a bearer token, checked on every
   route for the user, the organization and the role
   (`backend/app/api/deps.py`). The session token is sent in a header, not
   a cookie, so another site cannot make the browser use it.
2. **Agent or SDK → API and gateways.** An agent authenticates with its own
   key (`X-Agent-Key`, kept hashed) and signs its checks, records and
   delegations with an Ed25519 key it made itself; the server verifies each
   signature and never holds the private key ([agent signatures](agent-signing.md)).
3. **Server → egress proxy and sensor.** In enforce mode these follow only
   a policy release signed with administrators' passkeys, checked against
   the key manifest pinned on them (one the operator pins, or the first one
   seen); the server alone cannot loosen what they enforce
   ([egress proxy](../proxy/README.md), [pvp/edge.md](pvp/edge.md)).
4. **Collectors → ingestion.** The endpoint agent and the browser extension
   use an ingestion key tied to one source, never a person's session.
5. **Application → database.** The API and the workers connect as a role
   that can only read and insert on the audit tables; only migrations use
   the owner, and a superuser-owned guard stops even the owner from
   disabling their triggers ([self-hosting](self-hosting.md)).
6. **Server → outside services.** Addresses an admin configures (AI
   providers, webhooks, identity providers, collectors) cannot reach private
   or internal networks unless allowed; the check is made when connecting,
   so a name that resolves to an internal address is refused too.
7. **Server → the public.** Audit checkpoints leave the server signed and
   time-stamped, to places it cannot rewrite (Sigstore Rekor, S3 Object
   Lock); `tools/provenza_audit.py` checks them without trusting the server
   ([audit proofs](audit-proofs.md)).
8. **Release → installation.** A release is signed with build provenance;
   `install.sh` and `upgrade.sh` compare the checkout with the signed
   release record ([releases](releases.md)).

## Secure design principles

The principles of Saltzer and Schroeder, and where Provenza applies them:

- **Economy of mechanism.** One decision path (`backend/app/pvp/`) answers
  agent checks, whichever gateway or SDK asks; one audit log, one hash chain, one
  checkpoint format, one offline verifier for all of it.
- **Fail-safe defaults.** What is not allowed is refused: an agent without
  its own signing key cannot act; an unknown tool is not allowed; the egress
  proxy that loses Provenza for longer than its offline time refuses
  everything.
- **Complete mediation.** Each API route checks the caller on each request;
  each action is checked before it runs and its record must match that
  check (`check_id`, bound to the agent, tool and input hash); the proxy and
  the sensor check each outbound connection against the policy.
- **Open design.** The code is open, and so are the evidence format
  ([PVP specification](pvp/spec.md)) and its test vectors; nothing depends
  on a secret algorithm. Keys are the only secrets.
- **Separation of privilege.** Loosening a signed policy, lifting a stop and
  releasing a quarantine each need an administrator's passkey signature, and
  a policy release needs as many administrators as its quorum.
- **Least privilege.** Roles (`admin`, `approver`, `user`, `auditor`,
  `compliance`); keys with one purpose and, for export keys, one scope; a
  delegation may only narrow what its sender holds; the application's
  database role only reads and inserts the audit tables; the endpoint agent
  runs unprivileged, with only the capabilities it needs.
- **Least common mechanism.** Every organization's data is filtered by its
  own id on each query, with tests that one organization cannot reach
  another's; machines use their own keys, never a person's session.
- **Psychological acceptability.** Passkeys instead of typed secrets for the
  signatures that matter; a held action is approved in the console with the
  arguments shown as the agent's model sees them
  ([hidden text](hidden-text.md)).

## Common weaknesses and how they are countered

| Weakness (OWASP Top 10, CWE Top 25) | How it is countered |
|---|---|
| Injection (SQL, CWE-89) | SQLAlchemy with bound parameters; the few SQL statements built as text take only fixed fragments from the code, values are always bound |
| Cross-site scripting (CWE-79) | React escapes what it renders; a Content Security Policy allows scripts only from the site itself and no plugins or framing; the API answers with `default-src 'none'` |
| Cross-site request forgery (CWE-352) | the session is a bearer token in a header, which another site cannot attach; the one cookie, the short-lived state of a single sign-on, is `HttpOnly` and holds no session |
| Broken access control (CWE-862, CWE-863) | a role and organization check on each route; tests that one organization cannot reach another's data |
| Authentication weaknesses (CWE-287, CWE-307) | passwords hashed with bcrypt; two-factor sign-in (TOTP), which an organization can require; login throttled per address and per account; sessions end after 30 minutes idle and 8 hours in all |
| Sensitive data exposure (CWE-200, CWE-312) | keys and tokens stored as SHA-256 hashes and shown once; secrets the server must use encrypted at rest; credentials for agents' routes sealed to the egress proxies' own keys; prompts and answers not stored |
| Server-side request forgery (CWE-918) | outside addresses checked at connect time against private and internal ranges |
| Replay (CWE-294) | single-use nonces enforced by database unique constraints; signed requests older than 5 minutes refused |
| Weak cryptography (CWE-327) | Ed25519, ML-DSA-65 (FIPS 204), SHA-256, TLS through Caddy; certificates of outside services are verified; no algorithm with known serious weaknesses is used by default |
| Untrusted input (CWE-20) | request bodies validated by Pydantic schemas with types, lengths and allowed values; unknown fields refused where they could change meaning |
| Tampering with logs (CWE-117) | append-only audit tables enforced by triggers and database roles, hash-chained, signed and published |
| Vulnerable dependencies (CWE-1104) | dependencies pinned; `pip-audit`, `npm audit` and `govulncheck` in CI; Dependabot; CodeQL and Bandit static analysis ([dependencies](dependencies.md)) |

## What keeps this true

- Every change goes through a pull request with CI: tests (backend
  statement coverage at least 85%), ruff and ESLint, CodeQL, dependency
  audits, and a check that the source archive rebuilds the same.
- Security fixes come with a test that would have caught the problem.
- Vulnerabilities are reported privately and handled as
  [SECURITY.md](../SECURITY.md) describes.
- This document is reviewed when the threat model or a trust boundary
  changes.
