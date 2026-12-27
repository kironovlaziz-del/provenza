# Proof of Authority

An audit log answers *what happened*. Proof of Authority answers the
question that matters after something goes wrong: **who allowed it**. For
one agent action, one file shows the whole chain of authority behind it,
every link signed, and a standalone tool checks the file offline without
trusting the Provenza server.

```
a person's passkey ──────certify──► the enrollment they let the agent in with
                                     (the agent's own key signs the same one)
a person's passkey ──────certify──► the task they gave the agent
administrators' passkeys ──sign──► the policy release in force
                                     (its bundle: the agent's rights and
                                      the tool definitions approved;
                                      its manifest: the agent's key)
the delegating agents' keys ─sign─► each hop of the delegation chain
the agent's key ─────────sign─────► the request for this very call
a person's passkey ──────certify──► the approval, when one let it run
the audit key ───────────sign─────► the checkpoint the action is sealed under
```

A **completeness report** goes with it: every action of one agent over a
period, shown to be all of them.

## Who added the agent

Every agent has a person behind it: the administrator who added it, and the
one who is accountable for it now. Both can say so in their own signature,
so that it does not rest on the server's word.

- **Adding an agent.** When an administrator issues an enrollment token
  (**AI agents → Connect an agent**, or the full form), their browser signs
  what the token is for - the agent's name, its rights, until when - with
  the session key their passkey certified, as it signs an approval. The
  agent then joins by signing the same enrollment with its own key
  ([enrollment](agent-signing.md)). So the chain is: a person's passkey, the
  enrollment, the agent's key. A new key for an agent that lost its own is
  let in the same way.
- **Answering for an agent that is there.** On the agent's page, under **Who
  answers for it**, its accountable owner can press **Sign for this agent**:
  an agent added before this existed, or one handed over to them. They sign
  for the agent and the key it has at that moment. It does not claim that
  they added it: who added an agent is never signed after the fact. When the
  owner changes, the signature of the one before no longer counts for the
  agent.

Signing is optional. An administrator without a passkey, or a script that
issues tokens through the API, adds agents as before; the agent's page, the
audit log and the proof then say that nobody signed. With **Agent identity →
Require signed enrollments** on, a token works only once the administrator who
issued it signed it, and no agent or key is registered without a token
(agents that are already there keep working). The setting is part of the
[signed policy](policies.md): once a release has it on, only a release turns it
off.

The audit log records who issued the token, who signed it (`signed`, with the
statement's SHA-256 and the passkey's fingerprint), the agent that joined with
it (`agent_enrolled`, with the same SHA-256), each change of owner and each
owner's signature (`owner_signed`).

What it shows is that the passkey of that person signed exactly this. That
they read it with care, it cannot show. The rights in it are those of the
token when it was signed; what the agent may do at the time of an action is
what the signed policy release says.

## A task from a person

An agent gets its goal from a person and decides on its own how to reach
it. That request is the first link of the chain, so a person can give it
signed: on the agent's page, **Task from a person → Give a task** - what
the agent is to do, which of its tools it may use for it (empty: all of
them), and for how long (up to 7 days). The browser signs the task with the
session key the person's passkey certified, as it signs an approval; only
administrators and approvers give tasks. One task is in force per agent: a
new one ends the one before, and **End the task** ends it at once. Ending
is signed the same way, so when a task stopped being in force is a
person's word too: the proof carries the end statement - or, for a task
that was replaced, the signed task that replaced it.
A [stop](kill-switch.md) ends a task too: a task given before the agent
was last stopped is refused once the stop is lifted (`task.before_stop`),
so a person gives it again.

Some tools should run only for a task given by the right people: payments
only for a task from finance, a production change only for a task from an
administrator. An agent policy rule says so - on the Agent Policies page
(**Only for a task from certain people**), or through the API
(`POST /api/v1/agents/policies/`):

```json
{"task_from": {"tool_patterns": ["payments.*"], "roles": ["admin"],
               "emails": ["cfo@example.com"], "effect": "deny"}}
```

A call to a tool the patterns match must be made for a task a person gave,
and that person must have one of the roles or one of the e-mail addresses
(case does not matter). No task, or a task given by someone else, is refused
(`policy.task_giver_not_allowed`) - or, with `"effect": "approval"`, held
for a person's approval (`approval.task_giver`). The person is judged as
they are now: one who lost the role, or is no longer active, gives no such
task. The rule is part of the signed policy, and an egress proxy judging the
call under it gets who gave the task from the server with the plan.

The agent names the task on its calls, inside its signed request:

- **SDKs** - read it with `agent.current_task()` and wrap the work in
  `with agent.task(task["id"]):` (JavaScript: `currentTask()` and
  `withTask(id, fn)`; Go: `CurrentTask(ctx)` and `WithTask(ctx, id)`);
- **agent mode** (`provenza-proxy`) - nothing to set up for an MCP client:
  agent mode reads the agent's task in force (with the agent's key, every
  10 seconds at most) and signs each MCP `tools/call` for it. A client
  that knows better names the task itself - the header
  `X-Provenza-Mandate-Id: <id>`, or `params._meta["provenza/mandate_id"]`
  - and that comes first. Behind an egress proxy, agent mode reads the
  task through the proxy's relay to Provenza (`relay_provenza`); without
  it, calls name no task;
- the agent reads the task in force with its own key:
  `GET /api/v1/agents/{id}/mandates/current`.

Provenza then checks the call against the task: the agent it was given to
(or a helper delegated by it, in its chain), the tool, the time, whether it
was ended. A call outside it is refused, and the action's evidence names the
task either way. A task counts only when the agent named it inside its own
signed request: a call that names one without the agent's signature - made
with the agent's API key alone - is refused, so "done for task N" in the
evidence is always the agent's signed word. With **Agent identity → Require a task from a person** on,
a call that names no task is refused.

## Get one

**Audit Log → Evidence.** Show an action's receipt, then press **Download
proof of authority**. For a completeness report, give the agent's ID and
the period under **Completeness report of an agent**.

Through the API (administrators, approvers, auditors and compliance
officers; the file holds the whole signed policy):

```
GET /api/v1/pvp/authority/{action_id}
GET /api/v1/pvp/completeness?agent_id=5&since=<unix>&until=<unix>
```

## Check it

```bash
python3 tools/provenza_audit.py authority authority-41.json \
    --fingerprint SHA256:…        # the organization's audit key
    --passkey SHA256:…            # an administrator passkey you trust (repeatable)
    --agent-fingerprint SHA256:…  # the agent's key, from its owner
```

Or without Python: open the [offline verifier](offline-verifier.md), one HTML
page, drop the file on it and give the same fingerprints under *What you
trust*.

```
VERIFIED  proof of authority for action 41 (db.read, allowed) of agent 2
          task:       task #9 given by approver 3 with passkey SHA256:Q2xk… (listed in the signed manifest) to agent 1 for 8 h (db.read): Reconcile the October invoices
                      ended 2026-11-15 17:02:11 UTC by user 3, signed
          policy:     release #4 (bundle v4 b587c3c109f5e4e7) signed by administrator 1 (passkey SHA256:jLXU…); history verified from release #1
          rights:     the signed policy gives agent 2 the tool db.read; its key SHA256:MnJ8… is the one in the signed manifest
          tool:       definition 3f9c1a07d2b84e65 (computed by the Provenza mcp_gateway) is the one the signed Tool Registry pins for db.read
          delegation: agent 1 -> agent 2 (hop 7, signed by SHA256:NDWC…)
          added:      agent 2 was added as 'invoices' by admin 1 with passkey SHA256:jLXU… (listed in a signed manifest) on 2026-11-02 08:14:40 UTC; the agent's own key signed the same enrollment #12
          agent:      agent 2 signed the request for this call with key SHA256:MnJ8…
          approval:   approved by approver 3 with passkey SHA256:Q2xk… (listed in the signed manifest)
          record:     sealed in seal 12; checkpoint of 2048 records of organization 1 signed by SHA256:3kJC…
```

What each line checks:

| Link | Checked |
|---|---|
| **task** | When the call names a task: the file carries the task the evidence names (its statement hashes to it), the person's session key signed it and their passkey certified that key, and an allowed call is inside it - the agent it was given to or the root of its delegation chain, the tool, the time. The text is what the person signed. A task that ended carries what ended it, signed by a person (their end statement, or the task that replaced it); an allowed call dated after that is a failure. |
| **policy** | The release the action names (number and bundle hash, part of its sealed evidence) is in the file, and so is every release before it, back to the organization's first. Each one hashes to what was signed, carries its governing quorum's passkey signatures (WebAuthn, the person verified), and is governed by the release before it; the history starts at release #1. A quorum counts people and passkeys: one passkey listed for two administrators counts once. A passkey's fingerprint is computed from its key, never read from the file ([spec](pvp/spec.md), section 2). Every release is the organization's whose signed audit log holds the action (the checkpoint's, not what the file says), and for an allowed action the release was signed before the action was recorded and had not passed its `not_after`. `--passkey`: one of your passkeys signed the release the action was decided under. |
| **rights** | For an allowed action, the signed bundle has the agent active and the tool in its allowed tools. The agent's key is the one the signed manifest lists. |
| **tool** | When the evidence names the tool's definition (`tool_definition`): its digest - computed by the gateway or proxy that fetched the definition, or reported by the agent - against the digest the signed release's Tool Registry pins for the tool (exact name first, else the longest matching pattern). An allowed call whose digest differs, or that has none, while the signed registry enforces a pin, is a failure. A refused call shows the two digests. Without a signed release the pin compared is the one the server recorded. |
| **delegation** | Each hop that brought the agent into its chain is signed by the delegating agent's key, and that key is in the signed manifest. A hop signed for another chain is a failure. A hop that names its tools passes this one on, and for an allowed action the grant had not expired (`expires_in` from its signed `issued_at`). A task given to the root of the chain counts only for the root reached through those hops. |
| **added** | When a person signed for the enrollment: their session key signed it and their passkey certified that key; the agent's key signed an enrollment with the same number, name and organization; and each rotation since is signed by the key before and by the new one, up to the key that signed this action. The person's passkey is looked for in every signed manifest of the history, as they may have left since. When nobody signed, the line says so. |
| **owner** | When the agent's owner at the time had signed for it: the same signature check, for this agent and one of those keys, before the action. |
| **agent** | The agent's own signature: on its action record (SDKs), or on the request for this call when a Provenza gateway executed it (agent mode signs each MCP call). |
| **witness** | When an egress proxy sent the call: its signed receipt names exactly this action (part of the receipt check), and its key is the one the signed manifest lists for a proxy. |
| **approval** | When a person approved the call: the receipt's signed approval (session key certified by passkey), and that passkey is listed in the signed manifest. When the call came with the state it depends on (`state` in the evidence), the person approved it in exactly that state: the approval's signed `state_sha256` is the evidence's - and, when the agent reported the state, the hash it signed in its request. |
| **passkeys** | Every passkey assertion in the file - the release signatures, the task's and the approval's session certificates - was made for the relying party the signed manifest names (`rp_id`): its authenticator data's `rpIdHash` is SHA-256 of that name. A release's signatures are checked against the manifest that governs it. |
| **record** | Everything in the receipt: the evidence is a leaf of its seal, the seal a record of the audit log, the log signed by the audit key. |

A link that is **absent** rather than broken is reported as `not proven`,
and the first line reads `VERIFIED, WITH GAPS`:

- `policy` - the organization had no signed release in force (signing is
  optional), or the action was recorded before Proof of Authority. The
  agent's rights then rest on the server's word. Sign a release
  (**Rules → Policy hierarchy → Signed policy**) to close it.
- `agent` - a Provenza gateway executed the call and the agent did not
  sign it: an MCP client connected without agent mode, identified only by
  its key. `provenza-proxy connect` sets up agent mode.
- `delegation` - a hop by a keyless agent (only where the organization
  allows keyless agents).
- `task` - the passkey of the person who gave the task is not in the signed
  manifest (added after the release): who they are rests on the server's
  word. The next signed release lists it.
- `added`, `owner` - the passkey of the person who signed for the agent is in
  no signed manifest of the history: who they are rests on the server's word.
- `witness` - the proxy's key is not in the signed manifest (registered
  after the release): which proxy signed rests on the server's word.
- `passkeys` - a signed manifest in the file names no relying party (a
  release signed before manifests named it): which site the passkeys signed
  for was not checked. The next signed release names it.
- `tool` - the definition's digest is the agent's own report (no Provenza
  gateway or proxy computed it); or an allowed call's definition differs
  from the pinned one because the signed Tool Registry was in `monitor`
  mode, or the entry was not `approved`, so it was not refused.

`--require-full` turns gaps into a failure (exit status 1). A changed
document, a missing release, a forged hop or a signature that does not
verify is always a failure.

## Completeness

```bash
python3 tools/provenza_audit.py completeness completeness-agent-2.json --fingerprint SHA256:…
```

```
VERIFIED  seals 18..23 are unbroken: 5120 action(s) recorded between 2026-11-08 00:00:31 UTC and 2026-11-15 23:59:12 UTC, signed by SHA256:3kJC…
          agent 2: 214 action(s) in the period 2026-11-09 00:00:00 UTC - 2026-11-15 23:59:59 UTC, and no other in these seals
          201 allowed, 11 denied, 2 pending_approval
```

Actions are sealed in batches, and each seal's audit record names the seal
before it. The report carries a run of consecutive seals covering the
period, one more on each side, each with every action it holds (all
agents': an action's evidence is ids, hashes and signatures, never its
input or output). The tool checks that each seal's record is in the signed
log, that its root is exactly the Merkle root of the actions given (none
added, dropped or changed), and that each seal names the one before it
(none left out between them). The agent's actions in those seals are then
all the actions Provenza recorded for it in that stretch.

**What it cannot show.**
- An action Provenza never saw: an agent calling a tool directly. Where
  that matters, close the other paths: [egress lockdown](egress-lockdown.md)
  and the [egress sensor](../sensor/README.md).
- Anything before the seal chain began. Seals written before this version
  name no predecessor; the report starts after them.
- The stretch after the last sealed action: when the period runs past it,
  the tool says the report rests on the server's word for the rest.

A report covers at most 20,000 actions; choose a shorter period for a busy
organization.

**Read by AMEP.** A verified completeness report can be imported beside an
[AMEP](https://github.com/stafordtituss/amep) evidence packet through the
informative profile `provenza-completeness/1`
([PROFILE.md](https://github.com/stafordtituss/amep/blob/main/interop/provenza/import/PROFILE.md)),
which AMEP maintains and checks against reports from a live Provenza
deployment. It reads the report as this section does: only the stretch the
seals prove counts, and only an allowed action is an effect a host could
leave out.

## Samples and test vectors

`sdk/testdata/authority/` holds sample files made by a Provenza server with
test keys, the way it makes them for an organization (what each shows, and
the command to check it: [its README](../sdk/testdata/authority/README.md)):

| File | What it shows |
|---|---|
| `proof-of-authority-mcp-task.json` | every link: a task an administrator signed, the signed release, the agent's rights and key in it, the MCP tool's definition the gateway hashed against the pin in the release, the agent's signed request, the sealed record |
| `proof-of-authority-approved.json` | a payment held for a person and approved with the approver's passkey |
| `proof-of-authority-delegated.json` | an action in a delegation chain, the hop signed by the delegating agent |
| `receipt-allowed.json` | **allowed**: an MCP call within the agent's rights and its argument rules, sent on by the gateway |
| `receipt-denied.json` | **denied**: the same agent and tool, an argument its rule forbids (a path under `secrets/`); refused, never sent on |
| `receipt-missing-authority.json` | **missing authority**: an agent whose rights in the signed policy do not include the tool; refused, never sent on |
| `receipt-proxy-witness.json` | a call the egress proxy sent with the credential it holds, with the proxy's own signed receipt (`witness`) |
| `proof-of-authority-proxy-witness.json` | the same call's Proof of Authority: the proxy's key is the one the signed manifest lists |
| `completeness.json` | every action of one agent over a period |
| `proof-of-authority-agent-added.json` | who let the agent in: an administrator signed its enrollment, the agent's key signed the same one and was rotated once since, and its owner signed for it |
| `proof-of-authority-two-releases.json` | a history of two releases: #2 adds a second administrator's passkey and is signed with the one release #1 lists |

The trust anchors to give the tool are in `sdk/testdata/authority-vectors.json`
under `keys` (the audit key, the administrator's and approver's passkeys,
the agent's key, the proxy's key). In real use they come from outside the
file, as [Check it](#check-it) says. That file also holds each sample as a
case, together with copies in which one thing was changed - the task's text,
a signature, a pin or the agent's rights in the release, the approval, a
delegation hop, the proxy's receipt, an action left out of a seal - or the
tool is given a key it must not accept, each with the verdict a verifier must
reach and why:

```sh
python tools/audit_vectors.py sdk/testdata/authority-vectors.json --list
python tools/audit_vectors.py sdk/testdata/authority-vectors.json                        # tools/provenza_audit.py
python tools/audit_vectors.py sdk/testdata/authority-vectors.json --exec "./my-verifier" # yours
```

The fields are those of the audit log's vectors
([audit-proofs.md](audit-proofs.md#test-vectors)), with `args.passkey`,
`args.agent_fingerprint`, `args.proxy_fingerprint` and `args.require_full` for
the options of the same names. Some cases are forgeries made with keys of
their own (a first release made again with another passkey, a manifest
claiming a trusted passkey's fingerprint, one passkey for a quorum of two),
and one shows a limit on purpose (`authority/release-re-signed-without-pin`). The action's hashes are in the two canonical
forms of the [PVP specification](pvp/spec.md), section 2 - neither is RFC
8785: the signed payloads, `input_sha256`, `output_sha256` and the evidence
use sorted keys, no whitespace and `\uXXXX` for non-ASCII; a tool definition
(`tool_definition`) uses the same with non-ASCII as UTF-8. The audit log's
records are hashed as [audit-proofs.md](audit-proofs.md) describes. The
samples are made by `backend/tests/test_authority_vectors.py`, which checks
every case.

**Schemas.** `docs/pvp/schemas/files/` holds JSON Schemas (draft 2020-12) of
the files themselves: `authority.schema.json`, `release.schema.json`,
`completeness.schema.json`, with the parts they share in
`common.schema.json`. They refer to the generated schemas of the PVP
messages in `docs/pvp/schemas/` by their `$id` (`urn:provenza:pvp:1:…`).
Every sample fits them (`backend/tests/test_file_schemas.py`). A schema
says what a file looks like, not that it verifies.

**Test keys.** Every key the samples were made with comes from a published
seed, so you can make the same keys and sign cases of your own - a file
that is well signed but wrong in meaning (a tool outside the task, an action
after the task ended, an expired delegation, a definition that differs from
an enforced pin). The `test_keys` member of `authority-vectors.json` lists
them: the n-th key of a kind has the seed
`SHA-256("provenza authority vectors v1/" + kind + "/" + n)`, counting from 1 (its `label` is `kind/n`); for `ed25519`
and `ml-dsa-65` the seed is the private key (RFC 8032; FIPS 204 seed form),
for `p-256` (passkeys) the private scalar is the seed as a big-endian
integer, modulo n - 1, plus 1. Each entry names what the key was used as
(an agent, the audit key, an administrator's passkey, a session key, the
proxy). They are test keys: never use them for anything real.

## Limits

- **Trust anchors are yours to give.** The file proves the chain is
  intact and signed by the keys it names. That those are *your*
  organization's keys comes from outside: the audit key fingerprint you
  saved or published, an administrator's passkey fingerprint (*My profile →
  Passkeys*), the agent's key from its owner.
- **The history starts at the first release.** Whoever signed the first
  release defined the first quorum; the tool shows it, and `--passkey`
  pins what you trust. Without `--passkey`, a file whose first release was
  made again by someone with a passkey of their own still verifies (the
  test vectors show it: `authority/release-re-signed-without-pin`); its
  policy line then names their passkey, not your administrator's.
- **A later release is not shown.** The file proves the release the
  action names was signed and in force by its dates; that no newer release
  had replaced it rests on the server's word.
- **The hop that starts a chain** is signed before the chain has an id.
  Which chain it started, the root agent signs right after
  ([chain.bind](agent-signing.md#binding-a-chain-to-its-first-hop)): the
  verifier checks the statement names this chain and the SHA-256 of the
  file's first hop, signed by the key that signed it - so a genuine first
  hop of another chain is refused. A chain without the statement (started
  by an older SDK, or before chains were bound) still verifies, with that link
  named as resting on the server's word. Hops after the first name their
  chain in what is signed, and a hop of another chain is refused.
- **An enrollment token is a bearer token.** The person signs what it is
  for, not which key will use it: whoever holds the token first joins with it.
  The agent's fingerprint, checked where it runs, says it is the one you
  meant; its owner can then sign for that very key.
- **Server-generated keys are not evidence** of the agent
  ([security model](security-model.md)). Re-enroll such agents with their
  own keys.

Formats: [PVP specification](pvp/spec.md), section 3.4 (the evidence's
`release`, `requested`, `mandate`, `tool_definition` and `state`, the seal chain,
the signed task; section 2 for how a tool definition is hashed) and
section 5.1 (agent mode's `X-Provenza-Action`).
