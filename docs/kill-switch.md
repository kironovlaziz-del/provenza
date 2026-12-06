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

## Engaging

`POST /api/v1/kill-switch/events` (admin):

```json
{"scope": "team", "target_id": 7, "reason": "unexpected payouts", "terminate_chains": true}
```

- `reason` is required (3-2000 characters).
- `agent` / `team` need `target_id`; the organization-wide levels take none and
  must repeat the scope in `confirm` (`"confirm": "org_traffic"`) - the page
  asks the admin to type `STOP` for that.
- The same stop twice (same level and target) is refused
  (`409 kill_switch.already_active`); a stop at another level is allowed, so
  you can escalate from a team to all traffic.
- `POST /api/v1/agents/{id}/kill` (the agent pages' **Kill**) is the same as
  an agent-level stop and returns its `event_id`; killing again returns the
  stop already in force.
- `org_traffic` also fails AI requests that were queued before the stop; they
  are not resumed when it is lifted.
- Notifications are sent with at most a few seconds' wait, so a slow channel
  never holds the button.

The event records what it changed:

```json
{"agents": [{"id": 12, "name": "billing-bot", "status": "active"}], "chains": [301], "team_ids": [7, 9]}
```

## Lifting

Lifting is signed, like a [release from quarantine](containment.md): the
administrator's session key, which their passkey certified when they signed
in, signs a statement that names this stop and the reason. Stopping is not
signed: a stop must never wait for anything.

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
administrator without a passkey adds one first (**My profile → Passkeys**). The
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
The result is stored on the event (`lift_result`) and shown in the history.

**Retiring a stopped agent** (agent page → Retire) ends the stop that holds
that agent alone: retired is final, so the stop has nothing left to hold. It is
recorded like a lift, by whoever retired the agent, with `lift_result.retired`
set and nothing given back (and no `lift_proof`), and the history shows *Ended: agent retired*. A
stop of a team or of every agent holds others too and stays in force.

The stops in force and the history scroll in place once there are many; a stop
in force is never hidden.

## Records

- [Agent Manifests](agent-manifest.md#revocation): every unexpired manifest of
  the agents a stop suspends is revoked (`POLICY_VIOLATION`) with the stop's
  audit record; once the stop is lifted, the next download issues a new one.
- Audit log: entity `kill_switch`, actions `engaged` and `lifted` (with the
  agent and chain ids); `agent` / `killed` for the agent-page Kill, and
  `assignment_changed` carries `kill_switch_event_id` when a move into a
  stopped team suspended the agent.
- Notifications: event type `kill_switch` (engaged and lifted).
- `GET /api/v1/kill-switch` (admin, approver): active stops and agents by
  status. `GET /api/v1/kill-switch/events`: history, active stops first.

Engaging, lifting and agent creation take one advisory lock per
organization, so a stop never misses an agent created at the same moment.
Agents killed before this feature have no event: reactivate them as before.
