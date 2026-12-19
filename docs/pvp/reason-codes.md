# Reason codes

Every verdict Provenza gives - a check's answer, a recorded action, its
sealed evidence, an OpenTelemetry record - carries a **stable reason
code** next to the text reason. The text is for people and may be worded
better over time; the code is for machines (an eval or release gate, a SIEM
rule, a dashboard) and never changes its meaning once released. A new cause
gets a new code.

The code says **why**; the decision says **what**: `allowed`, `denied` or
`pending_approval`. An `argument.*` code goes with a denial or with a hold,
as the rule's effect (`deny`, `require_approval`) says.

| Where | Member |
|---|---|
| `POST /api/v1/agents/actions/check` and the PVP `action.check` | `reason_code`, `checked` (with the values sent) |
| `POST /api/v1/agents/actions/record`, the actions list | `reason_code` |
| an action's evidence (PVP `action`, receipts, Proof of Authority) | `reason_code`, `checked` (without the values) |
| OpenTelemetry export | `pvp.reason.code` |

Evidence recorded before reason codes existed has neither member; it keeps
the form and hash it was sealed with.

## What was checked

`checked` lists the argument rules (`tools.arguments`, agent policies'
`argument_rules`) that applied to the call - only those, never the whole
payload - in the order they were checked, at most 100:

```json
{"policy": "payments", "tool": "payments.*", "arg": "amount", "op": "max", "limit": 100,
 "effect": "require_approval", "outcome": "violated", "value": 240}
```

- `policy`: the policy or level the rule is in; `tool`: the rule's tool pattern;
  `arg`, `op`, `limit` (the rule's `value`), `effect`: the rule itself;
- `outcome`: `held`, `violated` or `missing` (the argument was not sent);
- `value`: only in the answer to the check - the caller sent it - and only a
  number, a boolean, null or a string of at most 200 characters; otherwise
  `value_omitted` (`too_long`, `not_a_scalar`). The stored check and the
  evidence never hold the value: evidence is ids, hashes and signatures.

Rules after the one that denied are not checked. With a signed policy in
force the call is judged by the working copy and by the signed release; the
stricter verdict is the one whose code and `checked` are given.

## The codes

| Code | Meaning |
|---|---|
| `ok` | Allowed by every rule that applies. |
| `approval.granted` | Held by policy and approved by a person for exactly this call. |
| `approval.required` | A policy rule holds this tool for a person's approval. |
| `approval.task_giver` | A policy rule holds this tool for a person's approval unless it is made for a task given by the people it names. |
| `approval.state_changed` | Held again: a person approved this call in another state than the one it came in now; that approval is void. |
| `agent.inactive` | The agent is not active: stopped (kill switch), suspended, quarantined or revoked. |
| `chain.halted` | The delegation chain was halted by the circuit breaker (ASI08). |
| `chain.inactive` | The delegation chain is no longer active. |
| `chain.not_member` | The agent is not part of the delegation chain it named. |
| `chain.delegator_inactive` | An agent that delegated on the way to the chain's root is not active (stopped, suspended, quarantined or revoked). |
| `chain.stopped_since_delegation` | An agent on the way to the chain's root was stopped after the delegation was made; lifting the stop does not bring it back - delegate again. |
| `delegation.depth_exceeded` | The delegation chain is deeper than allowed. |
| `delegation.expired` | The delegation the agent acts under has expired. |
| `capability.escalation` | The call needs a capability the delegation did not grant. |
| `tool.not_allowed` | The tool is not among the agent's tools (or those its delegation passed on). |
| `model.not_allowed` | The model is not among the agent's models. |
| `policy.tool_denied` | A policy rule denies this tool. |
| `policy.tool_not_allowed` | A policy rule allows only other tools. |
| `policy.model_not_allowed` | A policy rule allows only other models. |
| `policy.action_type_denied` | A policy rule denies this kind of action. |
| `policy.task_giver_not_allowed` | A policy rule allows this tool only for a task given by the people it names (by role or e-mail); the call named none, or one given by someone else. |
| `argument.missing` | An argument a rule constrains is missing. |
| `argument.not_equal` | An argument is not the value a rule requires (equals). |
| `argument.not_in_list` | An argument is not one of the values a rule allows (in). |
| `argument.in_denied_list` | An argument is one of the values a rule forbids (not_in). |
| `argument.max_exceeded` | An argument is above a rule's maximum (max). |
| `argument.min_not_met` | An argument is below a rule's minimum (min). |
| `argument.too_long` | An argument is longer than a rule allows (max_length). |
| `argument.path_outside` | A path argument is outside the prefixes a rule allows (starts_with). |
| `argument.domain_not_allowed` | An e-mail argument is outside the domains a rule allows (domain_in). |
| `argument.pattern_not_matched` | An argument does not match a rule's pattern (matches). |
| `argument.pattern_matched` | An argument matches a pattern a rule forbids (not_matches). |
| `registry.not_approved` | The tool is not approved in the Tool Registry (new, pending or drifted). |
| `registry.blocked` | The tool is blocked in the Tool Registry. |
| `registry.definition_changed` | The tool's version or definition differs from the one pinned. |
| `registry.digest_required` | The tool is pinned; the call must report its version or definition digest. |
| `signed_policy.not_in_force` | The organization's signed policy cannot be used (expired or invalid). |
| `signed_policy.agent_not_listed` | The agent is not in the signed policy. |
| `signed_policy.agent_key` | The agent's key is not the one in the signed manifest. |
| `signed_policy.row_unsigned` | The server, tool, peer, route or model route that would carry the call is configured differently from the signed policy. |
| `task.required` | The organization requires a task from a person for every call; none was named. |
| `task.unsigned` | A task is named only in the agent's own signed request. |
| `task.unknown` | The task named does not exist. |
| `task.ended` | The task named was ended or has expired. |
| `task.before_stop` | The task named was given before the agent was last stopped; lifting the stop does not bring it back - a person gives it again. |
| `task.outside` | The call is outside the task named (another agent, or a tool it does not include). |
| `egress.invalid` | The egress action does not name its host correctly. |
| `egress.host_blocked` | The host is blocked in the organization's AI domain catalog. |
| `egress.cloud_not_allowed` | The host is a cloud AI service; the organization allows only self-hosted ones. |
| `route.invalid` | The proxy action does not describe its request correctly. |
| `route.unknown` | The egress route does not exist or is disabled. |
| `route.method_not_allowed` | The method is not allowed on the route. |
| `route.path_invalid` | The path is malformed (a traversal segment, an encoded separator). |
| `route.path_outside` | The path is outside the route's prefixes. |
| `route.body_too_large` | The body is larger than the route allows. |
| `enforcement.agent_unsigned` | Enforce mode: the agent did not sign the request itself. |
| `enforcement.executor_only` | Enforce mode: only an egress proxy executes actions. |
| `proxy.refused` | The egress proxy refused the call under the signed policy. |
| `gateway.definition_changed` | The tool's definition (or a peer's card) changed upstream since it was approved. |
| `gateway.upstream_unconfirmed` | The upstream could not confirm the tool or card. |
| `gateway.credential_sealed` | The credential is sealed to the egress proxies; the call must go through one. |
| `gateway.arguments_invalid` | The arguments do not fit the tool's input schema. |
| `gateway.state_unreadable` | The gateway could not read the state the tool's call depends on; a call whose state is unknown is not run. |
| `gateway.route_unavailable` | No gateway route or enabled AI connection serves the model. |
| `provider.not_allowed` | A policy does not allow the AI connection the model is served by. |
| `provider.cloud_not_allowed` | The organization allows only self-hosted AI providers. |
| `rate.limited` | The agent is over its requests-per-minute limit. |
| `refused.other` | Refused for a reason that has no code of its own. |

`refused.other` should not occur: it marks a refusal that has no code of its
own yet (the server logs it). Codes are defined in
`backend/app/core/reason_codes.py`; `backend/tests/test_reason_codes.py`
checks that every code the server gives is listed here.
