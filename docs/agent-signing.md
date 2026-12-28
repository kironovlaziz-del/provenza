# Agent signatures: how to sign, how to verify without trusting the server

Provenza records what agents delegate and do. When an agent has a signing
key, each delegation, each recorded action and each agent-to-agent message
is signed by the agent itself — with Ed25519, or, for a **hybrid** key, with
Ed25519 and the post-quantum ML-DSA-65 over the same bytes. This page specifies the format, and shows how anyone — an
auditor, a regulator, the agent's owner — can verify a record **without
trusting the Provenza server**.

## What a signature proves, and what it does not

A valid signature proves that whoever holds the private key matching the
signer's public key approved exactly these bytes. It does not tell you
*whose* key that is. The verification data (payload, signature, public key)
comes from the Provenza server, so a compromised server could, in principle,
swap all three for its own key and data.

The defence is the **key fingerprint**:

1. the agent's owner generates the key pair where the agent runs, registers
   only the public key, and writes down its fingerprint;
2. the verifier computes the fingerprint of the signer key on their own side
   (the browser, or `tools/provenza_sign.py`) and compares it with the
   owner's.

Matching fingerprints plus a valid signature mean the record was signed by
that agent's key — whatever the server says. A mismatch means the record is
not from that key.

The server never generates an agent's key. Agents registered by older
versions with a server-generated key are marked `key_origin: "server"`: the
server had the private key at that moment, so re-enroll them with their own
keys for evidence that does not depend on the server.

## Keys

- Algorithm: **Ed25519** (RFC 8032).
- Public key: the 32 raw bytes, **standard base64** (44 characters).
- Fingerprint: `SHA256:` + base64 of SHA-256 over the 32 raw key bytes,
  without `=` padding (50 characters). It looks like an OpenSSH fingerprint
  but is not one: `ssh-keygen -l` hashes the SSH key blob and gives a
  different value.
- The key must be a canonical encoding of a point in the Ed25519
  prime-order subgroup. Small-order ("weak") keys are refused at
  registration and never treated as valid: with such a key a fixed
  signature verifies for every message.

### Enrollment: the agent proves it holds its key

By default an agent joins only with a **one-time enrollment token** an admin
issues (AI agents → Connect an agent, the full registration form, or `POST /api/v1/agent-enrollment/tokens`).
The token carries the agent's rights - capabilities, tools, models, depth,
team - and an expiry; the agent cannot ask for anything else. Where the
agent runs (add `--hybrid` for the post-quantum scheme below):

```bash
pip install cryptography
python tools/provenza_sign.py enroll --server https://provenza.example.com --token pvz_enr_...
# ENROLLED  agent 42 (billing-bot)
#   key fingerprint  SHA256:...   <- give this to the auditor
#   saved to         provenza-agent.json  (private keys + API key, mode 600)
```

The simplest: **Connect an AI client** on the token's page gives one command
for the agent's machine; `provenza-proxy enroll` there makes the keys and
proves them the same way, then connects the client
([proxy/README.md](../proxy/README.md), "Connecting a client in one command").

Or press **Enroll in this browser** on the token's page: the keys are
generated in the browser (WebCrypto Ed25519, bundled ML-DSA-65), the
challenge is signed there, and the private keys go only into the downloaded
`provenza-agent.json` - the same file the tool writes, so `rotate` works
with it later. Move it to the agent's machine (mode 600).

The tool generates the keys on the agent's machine, asks for a challenge
(`POST /agent-enrollment/challenge`), signs the enrollment statement with
the new key - both halves for a hybrid key - and sends it
(`POST /agent-enrollment/enroll`):

```json
{"challenge":"<from the server>","enrollment_id":<id>,"name":"<agent name>",
 "org_id":<org>,"pq_public_key":<base64 or null>,"public_key":"<base64>",
 "type":"provenza.agent.enroll","v":1}
```

A challenge is single-use and valid for 5 minutes; a wrong signature spends
it, five failed proofs spend the token. The proof is stored with the key
(`agent_signing_keys.proof`).

### Rotation: old key consents, new key proves possession

```bash
python tools/provenza_sign.py rotate            # updates provenza-agent.json
```

With its own API key the agent asks for a challenge
(`POST /agents/{id}/signing-key/challenge`) and sends the rotation statement
signed by the **current** key and by the **new** one
(`POST /agents/{id}/signing-key/rotate`):

```json
{"agent_id":<id>,"challenge":"...","new_key_fingerprint":"SHA256:...",
 "new_pq_public_key":<base64 or null>,"new_public_key":"<base64>",
 "old_key_fingerprint":"SHA256:...","type":"provenza.agent.key_rotation","v":1}
```

A lost or revoked key cannot consent; then an admin issues a **re-key**
token (purpose `rekey`, the agent's page -> "Issue re-key token") and the
agent enrolls a new key with it. A lost signing key usually means the
machine holding the API key is gone too, so a re-key also issues a new API
key and the old one stops at once. A hybrid agent can only be re-keyed or
rotated to another hybrid key, and a key that was ever registered before
cannot come back through enrollment or rotation.

Direct registration (`POST /agents/register`) and key replacement by an
admin (`POST /agents/{id}/signing-key`) prove nothing, so they work only
where the organization turns on `allow_direct_registration` (Agent
Identity settings). Changing the key never breaks old records: each signed
record stores the public key that verified it (`signer_public_key`), and
the agent's page (**Keys and identity**) lists every key with the period it was current.

## Hybrid post-quantum signatures (Ed25519 + ML-DSA-65)

Ed25519, like every elliptic-curve scheme, would fall to a large quantum
computer; a record signed today can be forged then. ML-DSA (FIPS 204, the
NIST lattice-based standard) is designed to resist that, but is young. A
hybrid key uses both, and **a record is valid only if both signatures
verify** — a forger has to break both schemes.

- Scheme name: `ed25519+ml-dsa-65` (classical keys: `ed25519`).
- ML-DSA-65, *pure* mode, empty context string, over the **same canonical
  bytes** as the Ed25519 signature (no pre-hash).
- ML-DSA public key: the 1952 raw bytes, standard base64. Signature: 3309
  bytes, base64. Private key: the 32-byte FIPS 204 seed, base64.
- Fingerprint of a hybrid key: `SHA256:` + unpadded base64 of SHA-256 over
  the 32 raw Ed25519 bytes **followed by** the 1952 raw ML-DSA bytes. One
  value pins both halves; it differs from the Ed25519-only fingerprint.
- Requests carry the ML-DSA signature next to the Ed25519 one:
  `pq_signature` on `/agents/{id}/delegate` and `/agents/actions/record`.
  For a hybrid agent, `signature` alone does not verify: the delegation or
  action is refused.

```bash
python tools/provenza_sign.py keygen --hybrid
# private_key, pq_private_key   <- stay with the agent
# public_key, pq_public_key     <- register both (public_key + pq_public_key)
# fingerprint SHA256:...        <- covers both keys

python tools/provenza_sign.py sign PRIVATE_KEY payload.json --pq-private-key PQ_SEED
# {"signature": "...", "pq_signature": "..."}
```

An organization can **require** hybrid keys (Agents → Agent Identity → "Require
post-quantum signatures", `require_pq_signatures`). Then new keys and key
changes must be hybrid (`agent.pq_required`), and agents without a hybrid
key — Ed25519-only, or no signing key at all — are refused when they
delegate or record actions, until they get one. Records signed
earlier keep verifying with the key that signed them.

## Canonical form

The signature is over the UTF-8 bytes of the payload in this canonical JSON
form — exactly what Python produces with

```python
json.dumps(payload, sort_keys=True, separators=(",", ":"))
```

- object keys sorted at every level (by code point);
- no whitespace;
- strings escaped as JSON, with **every character above U+007E written as
  `\uXXXX`** (lowercase hex, UTF-16 code units — characters outside the BMP
  become surrogate pairs), so the result is pure ASCII;
- numbers are integers (timestamps in Unix seconds);
- `null`, `true`, `false` as usual.

Example: the task "Отчёт ✓" is signed as `"\u041e\u0442\u0447\u0451\u0442 \u2713"`.

Verifiers should not re-serialize: Provenza returns the exact signed text as
`signed_message`. Check the signature over those bytes, then check that
`signed_message` is the canonical form of the payload you are shown.

### Delegation payload

```json
{"chain_id":<chain id or null>,"delegated_capabilities":[<sorted>],
 "expires_in":<seconds or null>,"from_agent_id":<agent id>,
 "issued_at":<unix seconds>,"nonce":"<single-use>","task":"<text>",
 "to_agent_id":<agent id>}
```

`delegated_capabilities` is sorted before signing. A delegation that hands
over only some tools adds `"delegated_tools":[<sorted, unique>]`; the key is
present only when the request carries `delegated_tools`, so payloads of
agents that do not delegate tools are unchanged.

### Binding a chain to its first hop

The hop that starts a chain is signed before the chain has an id, so it
says `"chain_id":null`; every later hop and every action in the chain names
the id. Right after that first hop, the root agent signs which chain it
started, with the same key:

```json
{"agent_id":<root agent id>,"chain_id":<the new chain's id>,
 "chain_root":"<SHA-256 hex of the first hop's canonical payload>",
 "issued_at":<unix seconds>,"nonce":"<single-use>","type":"chain.bind"}
```

`POST /agents/{id}/delegation-chains/{chain_id}/bind` with `chain_root`,
`nonce`, `issued_at`, `signature` (and `pq_signature`). The answer to the
delegation carries `chain_root`; compute it yourself from what you signed
and refuse an answer that names another. The SDKs do all of this inside
`delegate()` and say `bound` in its answer. With the statement, a verifier
follows any action back to the very hop that started its chain without the
server's word (`provenza_audit.py authority`); without it - a chain from an
older SDK - that link is named as resting on the server's word.

### What the server checks on every hop

Rights are computed by the server, never taken from the request:

- in an existing chain the delegating agent must be its root or have been
  reached by a hop (`not_in_chain` incident otherwise), and its own grant
  must not have expired;
- delegated capabilities and tools must be within the delegating agent's
  rights in the chain; once a hop names tools, later hops that name none
  inherit that list - tools only narrow from there (until then each agent
  uses its own registered tools);
- what an agent can use is the grant narrowed to its own registration;
- depth is the delegating agent's depth + 1, within its own and the chain
  root's `max_delegation_depth`; the TTL never exceeds the parent's;
- both agents must be active, and an agent cannot delegate to itself.

What an action needs comes from the Tool Registry: each matching entry
(exact name and globs) lists `required_capabilities`, and the action needs
all of them. Requests that declare `action_capabilities` are refused (422).

### Recorded action payload

```json
{"action_type":"...","agent_id":<id>,"chain_id":<id or null>,"check_id":<id>,
 "input_sha256":"<hex>","output_sha256":"<hex>","tool_name":"..."}
```

`check_id` is the string token returned by `/actions/check`.
`input_sha256` / `output_sha256` are SHA-256 hex digests of the input and
output in the same canonical form.

## Revoking a key

Agents → the agent → *Signing key history* → **Revoke**, or
`POST /agents/{id}/signing-keys/{key_id}/revoke {"reason": ..., "compromised_since": ...}`.

- The key enters the organization's revocation list (`GET /agents/key-revocations`).
  The list is append-only (database trigger), and every entry is also an
  audit record (entity `agent_key_revocation`) - so it is covered by the
  signed audit checkpoints and can be proven offline (docs/audit-proofs.md).
- `untrusted_from` is the revocation time, or `compromised_since` when the
  key is known to have leaked earlier. A signature received at or after it
  is **not trusted** even though it verifies; one received before still
  stands - retiring a key does not void its past.
- Revoking the agent's current key leaves it without one: it cannot act
  until it gets a new key.
- A revoked key can never be registered again, by any agent.

Evidence files carry `signed_at` (when the server received the record),
the key's `revocation` entry if any, and `trusted`. Offline, pass the list
you exported - not the server's claim inside the evidence:

```bash
python tools/provenza_sign.py verify evidence.json --fingerprint SHA256:... --revocations revocations.json
```

## Evidence files

The delegation map offers "Download evidence"; the API serves the same JSON
at `GET /api/v1/agents/delegation-hops/{id}/verification` and
`GET /api/v1/agents/actions/{id}/verification`:

```json
{
  "format": "provenza-signature-evidence/1",
  "record": "delegation_hop",
  "record_id": 42,
  "agent_id": 7, "agent_name": "support-bot",
  "algorithm": "ed25519+ml-dsa-65",
  "signed_payload": { ... },
  "signed_message": "{\"chain_id\":null,\"delegated_capabilities\":[...],...}",
  "signature": "<base64>",
  "public_key": "<base64>",
  "pq_signature": "<base64, hybrid keys only>",
  "pq_public_key": "<base64, hybrid keys only>",
  "key_fingerprint": "SHA256:...",
  "key_origin": "agent",
  "server_verified": true
}
```

`algorithm` is `ed25519` or `ed25519+ml-dsa-65`; for a classical key the
two `pq_` fields are `null`. A verifier decides the scheme from the keys,
not from the label: if `pq_public_key` is present, the ML-DSA signature
must verify too.

`key_fingerprint`, `server_verified` and `key_origin` are the server's
statements. A verifier recomputes the first two; `key_origin` ("agent":
only the public key was ever registered, "server": generated at
registration) cannot be checked from the evidence — the fingerprint
comparison is what makes the result independent of it.

## Verifying offline

```bash
python tools/provenza_sign.py verify evidence.json --fingerprint SHA256:<from the agent's owner>
```

It checks that `signed_message` is canonical, that it matches
`signed_payload`, that the signature is valid — for a hybrid key, both
signatures — and, with `--fingerprint`, that the signer key is the expected
one. Exit status 0 means verified.

With OpenSSL 3 instead (bash; OpenSSL does not reject weak keys, so also run
`tools/provenza_sign.py fingerprint <public_key> [<pq_public_key>]` to be
sure the key is a real one and to get the fingerprint to compare):

```bash
jq -j .signed_message evidence.json > msg.bin
jq -r .signature evidence.json | base64 -d > sig.bin
# wrap the raw key in SubjectPublicKeyInfo DER (fixed 12-byte Ed25519 prefix)
( printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; jq -r .public_key evidence.json | base64 -d ) > pub.der
openssl pkeyutl -verify -pubin -inkey pub.der -keyform DER -rawin -in msg.bin -sigfile sig.bin
```

For a hybrid key, also the ML-DSA-65 half (OpenSSL 3.5 or later):

```bash
jq -r .pq_signature evidence.json | base64 -d > pqsig.bin
# SubjectPublicKeyInfo DER for ML-DSA-65: fixed 22-byte prefix + 1952-byte key
( printf '\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xa1\x00'
  jq -r .pq_public_key evidence.json | base64 -d ) > pqpub.der
openssl pkeyutl -verify -pubin -inkey pqpub.der -keyform DER -rawin -in msg.bin -sigfile pqsig.bin
```

Both commands must print "Signature Verified Successfully".

The browser check on the delegation map does the same — Ed25519 with
WebCrypto, ML-DSA-65 with the `@noble/post-quantum` library bundled into the
app (nothing is loaded from a CDN) — shows the fingerprint it computed itself and only the content of the signed
message. It is convenient, but it runs code served by Provenza — for proof
that does not depend on the server, use the offline check.
