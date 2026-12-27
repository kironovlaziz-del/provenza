# Kill switch

Overview → **Kill switch** stops AI at one of four levels and undoes each
stop exactly.

| Level | Stops | While in force |
|-------|-------|----------------|
| `agent` | one agent | the agent cannot be switched back on by hand |
| `team` | every agent of the team and of its sub-teams | an agent created in or moved into the team or a team below it - including sub-teams created or moved there later - starts suspended; an agent it stopped stays held even if moved out |
| `all_agents` | every agent of the organization | every new agent starts suspended |
| `org_traffic` | every agent, **and** every call through the LLM gateway | as `all_agents`; gateway calls answer `503 kill_switch` |

Agents are stopped by suspending them, so every place an agent acts refuses
it already: agent keys, the policy engine, the gateways and delegation. On a
host with the egress sensor, the stopped agents' network is cut and their
processes are frozen and killed within about a second, and thawed when the
stop is lifted ([Stopping an agent's processes](egress-lockdown.md#stopping-an-agents-processes)).
Agents already suspended or quarantined ([automatic containment](containment.md))
are left out - they were not stopped by this decision. With *End their delegation chains* (default) the active
and tripped chains the stopped agents root are terminated.

An agent stopped in the middle of a chain cuts off everything it handed
on: a call whose rights came through it is refused while it is stopped
(`chain.delegator_inactive`), and a delegation made before the stop does
not come back when the stop is lifted (`chain.stopped_since_delegation`) -
resuming is a new grant, not a restore, so the agents delegate again.
The same holds for a stopped agent's own grant into a chain. Branches of
the chain that do not pass through the stopped agent keep working.

A task a person gave an agent before its last stop does not come back with
the lift either (`task.before_stop`): a person gives it again
([Proof of Authority](proof-of-authority.md)).

A stop also closes what waits on a person for the agents it covers: their
calls pending approval are denied, and approvals given but not used yet are
void - an approval decided before the agent's last stop releases nothing,
also after the stop is lifted (the agent asks again). Every stop gets a
[receipt](#the-stop-receipt) that says what it reached, signed by the
enforcement points themselves.

## Engaging

`POST /api/v1/kill-switch/events`:

```json
{"scope": "team", "target_id": 7, "reason": "unexpected payouts", "terminate_chains": true}
```

- **Administrators** stop at every level. **Approvers** stop an agent or a team,
  so whoever is on duty need not look for an administrator first; an
  organization-wide stop is refused to them (`403 kill_switch.admin_only`), and
  lifting stays with administrators.
- `reason` is required (3-2000 characters).
- `agent` / `team` need `target_id`; the organization-wide levels take none and
  must repeat the scope in `confirm` (`"confirm": "org_traffic"`) - the page
  asks the admin to type `STOP` for that.
- The same stop twice (same level and target) is refused
  (`409 kill_switch.already_active`); a stop at another level is allowed, so
  you can escalate from a team to all traffic.
- The agent pages' **Kill** makes an agent-level stop the same way.
  `POST /api/v1/agents/{id}/kill` (admin) is a shortcut to one without a
  signature: it returns its `event_id`, and killing again returns the stop
  already in force.
- `org_traffic` also fails AI requests that were queued before the stop; they
  are not resumed when it is lifted.
- Notifications are sent with at most a few seconds' wait, so a slow channel
  never holds the button.

The event records what it changed:

```json
{"agents": [{"id": 12, "name": "billing-bot", "status": "active"}], "chains": [301], "team_ids": [7, 9]}
```

### Signing a stop

A stop is signed like a [lift](#lifting), with the session key that the
person's passkey certified when they confirmed their sign-in, so in the moment
it is one click:

```text
POST /api/v1/kill-switch/events/statement   {"scope", "target_id", "reason", "terminate_chains"}  -> {"statement": {...}}
POST /api/v1/kill-switch/events             the same, with "statement" and "signature"
```

```json
{"type": "provenza.stop.engage", "v": 1, "org_id": 7, "user_id": 3, "session_id": "...",
 "scope": "team", "agent_id": null, "team_id": 7, "reason": "unexpected payouts",
 "terminate_chains": true, "issued_at": 1796500000}
```

- An **approver's** stop must be signed (`403 session.not_certified` until the
  sign-in is confirmed with a passkey).
- An **administrator's** stop is signed when it can be. Without `statement` and
  `signature` it goes ahead all the same: a stop must never wait for a lost
  key. The console waits at most three seconds for the signature, then stops
  without it. A signature that is sent must be right, or the stop is refused.
- One signature makes one stop (`409 kill_switch.signature_used`).

The proof is kept on the event (`engage_proof`, in the form of `lift_proof`
below). The audit record says `signed: true` with the statement's SHA-256, or
`signed: false`; the page shows *Signed* or *Not signed* on each stop.

A stop needs no signed [policy release](pvp/edge.md#31-signed-policy-releases):
the agents' changed status is not counted among the changes that wait for a
signature. Do not sign a release while a stop is in force if you can wait. It
would state the stopped agents as suspended, and keep them refused after the
lift until another release is signed; the *Signed policy* panel warns of that.

## Lifting

Lifting is signed, like a [release from quarantine](containment.md): the
administrator's session key, which their passkey certified when they signed
in, signs a statement that names this stop and the reason.

```text
POST /api/v1/kill-switch/events/{id}/lift/statement   {"reason": "..."}           -> {"statement": {...}}
POST /api/v1/kill-switch/events/{id}/lift             {"reason", "statement", "signature"}
```

Both admin. The statement is

```json
{"type": "provenza.stop.lift", "v": 1, "org_id": 7, "user_id": 3, "session_id": "...",
 "event_id": 41, "scope": "team", "agent_id": null, "team_id": 7,
 "reason": "payouts checked", "issued_at": 1796500000}
```

signed in its canonical form with the session key (Ed25519), at most five
minutes old ([signed objects](pvp/edge.md#3-signed-objects)). A statement
for one stop lifts no other, and the reason sent must be the one signed. A
session its passkey has not certified gets `403 session.not_certified`: an
administrator without a passkey adds one first (**My profile → Passkeys**). A
lift made through a [module](modules.md) may carry `terms`, signed with the
rest; Provenza itself adds none. A stop that a module made itself, it may also
lift on a permission an administrator signed beforehand. The
proof - the statement, the signature, the session's certificate and the
passkey's public key - is kept on the event (`lift_proof`) and checks
without the server; the audit record carries the statement's SHA-256.

For each agent the stop suspended:

- still suspended and held by no other active stop → back to the status it had
  (**restored**);
- still suspended but another active stop covers it → stays suspended and is
  added to that stop, which restores it when lifted (**kept**);
- changed since - retired, switched on, quarantined - → left alone (**skipped**);
  so is an agent whose role now requires a hybrid key it does not have.

Terminated delegation chains stay terminated; the agents start new ones.
Delegations made before the stop by or to a stopped agent, and tasks given
to it before the stop, stay cut off: they are made and given again.
The result is stored on the event (`lift_result`) and shown in the history.

**Retiring a stopped agent** (agent page → Retire) ends the stop that holds
that agent alone: retired is final, so the stop has nothing left to hold. It is
recorded like a lift, by whoever retired the agent, with `lift_result.retired`
set and nothing given back (and no `lift_proof`), and the history shows *Ended: agent retired*. A
stop of a team or of every agent holds others too and stays in force.

The stops in force and the history scroll in place once there are many; a stop
in force is never hidden.

## The stop receipt

A stop is only as good as what it reached. When a stop is engaged, Provenza
notes the enforcement points of the organization it must reach - every
enabled [egress proxy](pvp/edge.md#4-enforcement-points), and every enabled
[egress sensor](egress-lockdown.md) when the stop covers a workload - with
the key each has at that moment. Each point learns of the stop within about
a second (a sensor in its policy, a proxy at `GET /api/v1/egress-proxy/stops`,
both long polls), holds it, and answers with a statement signed by **its own
Ed25519 key**, generated on its host and never sent anywhere:

```json
{"type": "provenza.stop.ack", "v": 1, "org_id": 7, "stop_id": 41,
 "point": "egress_sensor", "point_id": 3, "acknowledged_at": 1796500003,
 "holds": {"workloads": [{"id": 12, "network": "isolated", "processes": "killed"}]}}
```

A sensor says, for each covered workload it governs on its host, whether its
network is cut and what became of its processes (`killed`, `frozen`,
`not_stopped` - refused, failed, or governed by user only - or `not_touched`
for a workload that is not an agent's); it answers once the containment pass
after the stop has run, so the statement is what is true on the host. A
service whose processes it killed is named also when nothing is left of it by
then. A proxy
says whom it refuses (`{"refuses": "all"}`, or `{"refuses": "agents",
"agents": [12]}`) - itself, also when it can no longer reach Provenza.

The receipt is made when every point answered, or **60 seconds** after the
stop, whichever comes first, and sealed in the audit log (entity
`kill_switch`, action `stop_receipt`), so it is checkpointed and published
like every record:

- who stopped what, when, and why;
- what the server did itself: the agents suspended, the chains terminated,
  the calls waiting for a person closed (`approvals_closed`) and the
  approvals not used yet voided (`approvals_voided`) - the gateways and the
  SDK checks refuse the agents on the server from the stop on; they have no
  key of their own, so this part is the server's own record;
- per point, its signed acknowledgement, or `not_reached` (no answer within
  60 seconds), or `no_key` (a point without a key of its own cannot
  acknowledge);
- the signed policy release in force (`policy_release`).

An answer after the receipt is recorded on its own (`stop_acknowledged_late`
under the point); the receipt stays as made. Stops made before receipts have
none.

**The keys are anchored outside the server.** A sensor registers its key once
(`POST /api/v1/egress-sensor/key`; a different key later is refused - a new
key is a new sensor, enroll it again), as a proxy does. The signed policy's
manifest lists each proxy's and each sensor's key fingerprint
(`egress_proxies` / `egress_sensors`, `key_fingerprint`), so a verifier checks
each acknowledgement against a key the administrators signed for - the server
cannot write an acknowledgement in a point's name. A sensor enrolled after
the last release acknowledges with a key no release lists yet: the receipt
verifies, marked not anchored, until the next release. Before signing, compare
the fingerprint the release lists with the one the host printed when it
registered its key (`journalctl -u provenzasensor | grep "sensor key registered"`;
a proxy prints `keys registered ... key_fingerprint=`).

```text
GET /api/v1/kill-switch/events/{id}/receipt   the receipt (null until made) and each point's answer
GET /api/v1/kill-switch/events/{id}/proof     the sealed receipt with its audit proof and the signed release
```

Both admin and approver. The proof is ready once a checkpoint covers the
receipt (409 before). Check it without the server:

```bash
python3 tools/provenza_audit.py stop stop-41.json --fingerprint SHA256:... [--passkey SHA256:...] [--require-all]
```

The [offline verifier](offline-verifier.md) page checks the same file in a
browser, as it checks a stop check below.

```text
VERIFIED  stop 41 (team 'Billing') by user 3 at 2026-12-17T10:02:11.000000Z: 2 of 3 enforcement point(s) acknowledged it, each signed with its own key
          ...
          egress proxy 2 (edge-2): not reached within 60s
```

It checks that the receipt is in the signed audit log, that each
acknowledgement names exactly this stop and point and verifies with its key,
and - with the release in the file - that the release's quorum signed it and
its manifest lists that very key for that point. `--require-all` fails unless
every point acknowledged. On the page, each stop has **Stop receipt**: who
answered, the download, and the command.

What it does not prove: an action already running at an outside service when
the stop came is not aborted, and a point that acknowledged can be lying only
if its host - and its key - is compromised.

## Checking that a stop still holds

A receipt shows a stop reached its points then; it does not show they still
hold it now. To ask, you send a **nonce of your own** - random bytes you
made, which nobody could know before you asked - and every enforcement point
the stop reached (and that has a key) answers, signed with its own key,
naming your nonce and what it holds at that moment. This is nonce-based
freshness as [RFC 9334](https://www.rfc-editor.org/rfc/rfc9334#section-10.2)
(RATS) describes it: you are the verifier, the points are attesters, and an
answer that names your nonce cannot be older than your question - not even
the server can replay an earlier one.

```text
POST /api/v1/kill-switch/events/{id}/checks          {"nonce": "<base64url of 16-64 random bytes>"}
GET  /api/v1/kill-switch/events/{id}/checks[/{check_id}]
GET  /api/v1/kill-switch/events/{id}/checks/{check_id}/proof
```

Admin and approver. The points hear of the question the way they heard of the
stop (within about a second) and answer:

```json
{"type": "provenza.stop.attestation", "v": 1, "org_id": 7, "stop_id": 41, "check_id": 5,
 "nonce": "q3Wk...", "point": "egress_proxy", "point_id": 2, "attested_at": 1796503600,
 "holds": {"refuses": "agents", "agents": [12]}}
```

The result is made when every point answered, or **30 seconds** after the
question, and sealed in the audit log (`stop_checked`). A point that did not
answer is `no_answer` - **not proven either way**, never "still stopped". Only
a stop in force can be checked, one question at a time, and a nonce is used
once per stop. On the page, **Check that it still holds** under a stop's
receipt makes the nonce in your browser and shows the answers. Offline:

```bash
python3 tools/provenza_audit.py stop-check stop-41-check-5.json --nonce=q3Wk... [--fingerprint SHA256:...] [--require-all]
```

Give the nonce with `=`, as above: a nonce can start with `-`, which a shell
command would otherwise read as an option.

It checks that every answer names your nonce, this stop and this check, and
verifies with the point's key - with the signed release in the file, the key
that release lists for that point. The answers prove freshness on their own;
once a checkpoint covers the result, the file carries its audit proof too.

## Records

- [Agent Manifests](agent-manifest.md#revocation): every unexpired manifest of
  the agents a stop suspends is revoked (`POLICY_VIOLATION`) with the stop's
  audit record; once the stop is lifted, the next download issues a new one.
- Audit log: entity `kill_switch`, actions `engaged`, `stop_receipt`,
  `stop_checked` and `lifted` (with the agent and chain ids); `stop_acknowledged_late` under the
  sensor or proxy, and `key_registered` when a sensor registers its key; `agent` / `killed` for the agent-page Kill, and
  `assignment_changed` carries `kill_switch_event_id` when a move into a
  stopped team suspended the agent.
- Notifications: event type `kill_switch` (engaged and lifted).
- `GET /api/v1/kill-switch` (admin, approver): active stops and agents by
  status. `GET /api/v1/kill-switch/events`: history, active stops first.

Engaging, lifting and agent creation take one advisory lock per
organization, so a stop never misses an agent created at the same moment.
Agents killed before this feature have no event: reactivate them as before.
