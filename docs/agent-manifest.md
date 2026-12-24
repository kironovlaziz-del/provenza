# Agent Manifest

Provenza issues an **Agent Manifest** for every agent: a signed record of the
agent's identity, the tools it was approved for and the audit log its actions
are recorded in. Anyone can check it offline, without access to Provenza. The
format is the open [Agent Manifest specification
v0.2](https://github.com/agentrust-io/agent-manifest) of AgenTrust; the manifest
verifies with its `agent-manifest` SDK.

**Where:** the agent's page → **Agent Manifest** downloads it as a `.cose` file.
Administrators, approvers, auditors and compliance officers can download it.

```text
GET /api/v1/agents/{id}/manifest        the payload, the COSE envelope (base64) and the signing keys
GET /api/v1/agents/{id}/manifest.cose   the COSE envelope
```

## What it binds

Provenza is the policy gate, not the agent, so the manifest uses the
specification's `composition-only` profile. It binds what Provenza governs and
names everything else as `unbound_artifacts`:

| Field | Content |
|---|---|
| `agent_id` | the SPIFFE ID the agent attested with ([workload attestation](attestation.md)), else `spiffe://<server>/org/<org>/agent/<id>` |
| `issuer` | `spiffe://<server>/org/<org>/provenza` |
| `artifacts.tool_manifest` | the approved MCP tools the agent may call through Provenza's MCP gateway: per tool, the hashes of its approved schema and description, and the Merkle root of the catalog ([how to recompute them](#the-tool-catalog)). A tool whose definition changes upstream is withheld until it is approved again (`rug_pull_policy: require-reapproval`). Bound only when every tool the agent is registered for is such a tool |
| `artifacts.decision_trace` | the organization's [audit log](audit-proofs.md): the root of its latest signed checkpoint, the number of records, the key that signs checkpoints |
| `hitl_record.required` | whether the agent's policies hold actions for a person's approval |
| `unbound_artifacts` | system prompt, model identity, RAG corpus, memory, supply chain and delegation chain (Provenza does not see them); the policy bundle (the specification names Cedar, Rego and AGT YAML only); the tool catalog when it cannot be bound completely |

The manifest is valid for 90 days. A new one is issued when what it binds
changes (tools, the approval requirement, the signing key), near expiry, or
when the agent is active again after it was revoked; it names the one it
replaces (`previous_manifest_id`), and that one is
[revoked](#revocation). Each issue is recorded in the audit log
(`agent_manifest_issued`, with the SHA-256 of the envelope). An agent that is
not active gets its latest manifest, revoked, and no new one; one that never
had a manifest gets `409 agent_manifest.agent_not_active`.

### The tool catalog

Anyone can recompute the catalog from the tool definitions the gateway
serves (`tools/list`), without Provenza:

- `schema_hash`: SHA-256 of the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)
  form of `{"input_schema": <inputSchema>, "output_schema": <outputSchema>}`,
  with `null` for a missing `outputSchema`;
- `description_hash`: SHA-256 of the RFC 8785 form of the `description`
  string (`""` when there is none);
- `catalog_hash`: the specification's Merkle root (section 3.2.3, test vector
  in Appendix D.2): tools sorted by `tool_id`, each leaf
  `SHA-256(0x00 || tool_id || 0x00 || schema digest || description digest)`
  over the raw 32-byte digests, interior nodes `SHA-256(0x01 || left || right)`.

`tool_id` and `tool_name` are the name the agent calls the tool by
(`<server>.<tool>`). The specification leaves open which bytes the two
per-tool hashes cover; this is Provenza's rule.

A manifest no longer counts once what it binds changes, even if no one asks
for a new one: when a tool of its catalog changes upstream (and is withheld),
is withdrawn or removed, or when the agent's tools, team, role or attested
identity change, or a policy changes whether its actions wait for a person,
the manifest is revoked (`ARTIFACT_CHANGE`) in the same transaction as the
change's audit record. A check every five minutes revokes any such change
committed without one. The next download issues a new manifest.

## Signature

The organization's audit key signs it: a `COSE_Sign` with two signers,
Ed25519 and ML-DSA-65 (post-quantum), over the RFC 8785 form of the manifest.
On a server without ML-DSA-65 it is a `COSE_Sign1` with Ed25519 only. The keys
are the ones listed under the audit log's keys (`GET /api/v1/audit-logs/keys`); when
the audit key is rotated, the next manifest is issued with the new key. If the
audit key may have been copied, see [If the audit key is
compromised](audit-proofs.md#if-the-audit-key-is-compromised).

While the audit key is [held outside the
server](audit-proofs.md#an-audit-key-held-outside-the-server), a documents key
that it certified signs manifests and their revocations instead;
`key_certificate` in the answer is the certificate.

## Checking it

```bash
pip install agent-manifest==0.15.0
```

```python
import base64, hashlib
from agent_manifest import RevocationStore, VerificationContext, verify_cose_manifest, verify_manifest

def kid_map(*keys_b64):  # the audit key's public keys, base64, as Provenza lists them
    out = {}
    for k in keys_b64:
        raw = base64.b64decode(k)
        out[hashlib.sha256(raw).hexdigest()] = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return out

envelope = open("agent-7-manifest.cose", "rb").read()
keys = kid_map(ED25519_PUBLIC_KEY, ML_DSA_65_PUBLIC_KEY)
print(verify_cose_manifest(envelope, keys).verified)            # True: both signatures
print(verify_manifest(envelope, VerificationContext(trusted_keys=keys), RevocationStore()).result)
# INCOMPLETE: authentic, and deliberately partial (composition-only)
```

Take the keys from a source you trust (the audit keys of the organization),
not from the file you are checking. A ready script is in AgenTrust's
integrations repository (`integrations/provenza-agent-manifest`).

## Revocation

A manifest is withdrawn before it expires ([AgenTrust spec v0.2
section 3.7](https://github.com/agentrust-io/agent-manifest/blob/main/spec/agent-manifest-spec-v0.2.md))
when it should no longer be trusted:

| What happened | `reason` |
|---|---|
| the agent was stopped by a [kill switch](kill-switch.md) or [quarantined](containment.md) | `POLICY_VIOLATION` |
| it was suspended by hand, or because its owner left ([offboarding](identity-provider.md#an-agent-never-acts-for-nobody)) | `OTHER` |
| it was retired | `AGENT_DECOMMISSION` |
| what it binds changed ([the tool catalog](#the-tool-catalog), the agent's tools, the approval requirement), or a new manifest replaced it for that reason | `ARTIFACT_CHANGE` |
| a new manifest replaced it because the audit key changed or it neared expiry | `SCHEDULED_ROTATION` |

Every unexpired manifest of the agent is revoked in the same transaction as
the audit record of the stop (or quarantine, suspension, retirement), so a
stopped agent holds none that verifies. A check every minute revokes
anything missed: a change committed without an audit record, and the
manifests of agents stopped before the upgrade. There is no un-revoke: the
list is append-only, like the audit log.

The record is the one the `agent-manifest` SDK reads (`SignedRevocationRecord`),
so its `FileCRL`, `SQLiteCRL` and `verify_manifest` take it as it is:

```json
{"manifest_id": "0193a6f2-...", "revoked_at": "2026-12-06T02:41:03+00:00", "reason": "POLICY_VIOLATION",
 "revoked_by": "spiffe://provenza.example.com/org/provenza-test/provenza",
 "revocation_signature": "<Ed25519, base64url>", "signer_key_id": "<SHA-256 of the raw public key, hex>"}
```

The signature is the audit key's Ed25519 half over the RFC 8785 form of the
first four fields. After the audit key is changed, the list is served signed
by the new key (the specification allows the issuer's successor key), so a
verifier trusts one key: the current one. Section 3.7 also describes a
record with `revocation_id`, `scope` and `transparency_log_entry`; the SDK's
verification does not read that one, so Provenza issues the SDK's, with
section 3.7's reason codes.

```text
GET /api/v1/agent-manifests/revocation-status?manifest_id=<id>   no sign-in: the record, or 404 if not revoked
GET /api/v1/agent-manifests/revocations.jsonl                     every revocation of the organization, one per line
GET /api/v1/agent-manifests/revocations                           the same, each with its audit proof
```

Whoever holds a manifest knows its id and can ask without an account; the
status answers for that one manifest only. The lists are for
administrators, approvers, auditors and compliance officers.
`GET /api/v1/agents/{id}/manifest` carries the record too (`revocation`).

With the SDK:

```python
from agent_manifest._revocation import FileCRL

crl = FileCRL("agent-manifest-revocations.jsonl", trusted_signer_key=ED25519_PUBLIC_KEY_RAW)
print(verify_manifest(envelope, VerificationContext(trusted_keys=keys), crl).result)  # REVOKED
```

### Proving the list complete

A signature shows a record is authentic, not that none was removed: AgenTrust
notes the same about its own revocation stores. Each revocation is also a
record of the [audit log](audit-proofs.md) (`agent_manifest_revoked`) that
carries the signed fields, its number (1, 2, ...) and the SHA-256 of the one
before it, and the log's checkpoints are signed (and [published](audit-proofs.md#publication)
where the organization switched that on). Offline:

```bash
python3 tools/provenza_audit.py revocations revocations.json --fingerprint SHA256:<audit key> \
    --crl agent-manifest-revocations.jsonl
```

checks that the list runs from the first revocation to the newest it names
with none missing, removed, renumbered or altered, that each is in the signed
log, and that each record verifies as the SDK checks it; `--crl` writes the
verified records for `FileCRL`. The [offline verifier](offline-verifier.md)
page checks the same list in a browser. What it cannot show: a revocation made after
the list was issued. A newer list must still begin with every revocation an
older one held.

## What it is not

- Not proof of what the agent runs: Provenza does not see its prompt, model or
  code. The verdict is `INCOMPLETE`, never `VALID`.
- Not proof that the agent may still act this second: a verifier knows of a
  revocation only once it asks ([revocation status](#revocation)) or loads
  a newer list. Check before relying on a manifest.
- No hardware attestation and no transparency log: the key is a software key on
  the Provenza server (`audit_key_sealed: false`).
- Approvals are not attached: Provenza records and signs them per held action
  ([agent signatures](agent-signing.md)); the manifest states only that they are
  required.
