# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Stable reason codes (docs/pvp/reason-codes.md): one machine-readable code
for every verdict, next to the text reason that stays for people. A code
never changes its meaning once released; a new cause gets a new code.

The code says why; the decision (allowed, denied, pending_approval) says
what. `argument.*` codes go with a denial or with a hold, as the rule's
effect says.

A reason built from a helper that returns text (the signed policy, a task,
a gateway's refusal after the check) carries its code as a Refusal: a str
that knows its code, so Decision picks it up without the text changing.
"""

import os
from typing import Any, Dict, List, Optional

CODES: Dict[str, str] = {
    # allowed
    "ok": "Allowed by every rule that applies.",
    "approval.granted": "Held by policy and approved by a person for exactly this call.",
    # held for a person
    "approval.required": "A policy rule holds this tool for a person's approval.",
    "approval.task_giver": "A policy rule holds this tool for a person's approval unless it is made for a task "
                           "given by the people it names.",
    "approval.state_changed": "Held again: a person approved this call in another state than the one it "
                              "came in now; that approval is void.",
    # the agent and its chain
    "agent.inactive": "The agent is not active: stopped (kill switch), suspended, quarantined or revoked.",
    "chain.halted": "The delegation chain was halted by the circuit breaker (ASI08).",
    "chain.inactive": "The delegation chain is no longer active.",
    "chain.not_member": "The agent is not part of the delegation chain it named.",
    "chain.delegator_inactive": "An agent that delegated on the way to the chain's root is not active "
                                "(stopped, suspended, quarantined or revoked).",
    "chain.stopped_since_delegation": "An agent on the way to the chain's root was stopped after the delegation "
                                      "was made; lifting the stop does not bring it back - delegate again.",
    "delegation.depth_exceeded": "The delegation chain is deeper than allowed.",
    "delegation.expired": "The delegation the agent acts under has expired.",
    "capability.escalation": "The call needs a capability the delegation did not grant.",
    "tool.not_allowed": "The tool is not among the agent's tools (or those its delegation passed on).",
    "model.not_allowed": "The model is not among the agent's models.",
    # policy rules (agent policies, the policy hierarchy, rule packs)
    "policy.tool_denied": "A policy rule denies this tool.",
    "policy.tool_not_allowed": "A policy rule allows only other tools.",
    "policy.model_not_allowed": "A policy rule allows only other models.",
    "policy.action_type_denied": "A policy rule denies this kind of action.",
    "policy.task_giver_not_allowed": "A policy rule allows this tool only for a task given by the people it "
                                     "names (by role or e-mail); the call named none, or one given by someone else.",
    # argument rules (tools.arguments, ASI02): which rule, in `checked`
    "argument.missing": "An argument a rule constrains is missing.",
    "argument.not_equal": "An argument is not the value a rule requires (equals).",
    "argument.not_in_list": "An argument is not one of the values a rule allows (in).",
    "argument.in_denied_list": "An argument is one of the values a rule forbids (not_in).",
    "argument.max_exceeded": "An argument is above a rule's maximum (max).",
    "argument.min_not_met": "An argument is below a rule's minimum (min).",
    "argument.too_long": "An argument is longer than a rule allows (max_length).",
    "argument.path_outside": "A path argument is outside the prefixes a rule allows (starts_with).",
    "argument.domain_not_allowed": "An e-mail argument is outside the domains a rule allows (domain_in).",
    "argument.pattern_not_matched": "An argument does not match a rule's pattern (matches).",
    "argument.pattern_matched": "An argument matches a pattern a rule forbids (not_matches).",
    # the Tool Registry (supply chain, ASI04)
    "registry.not_approved": "The tool is not approved in the Tool Registry (new, pending or drifted).",
    "registry.blocked": "The tool is blocked in the Tool Registry.",
    "registry.definition_changed": "The tool's version or definition differs from the one pinned.",
    "registry.digest_required": "The tool is pinned; the call must report its version or definition digest.",
    # the signed policy (docs/proof-of-authority.md)
    "signed_policy.not_in_force": "The organization's signed policy cannot be used (expired or invalid).",
    "signed_policy.agent_not_listed": "The agent is not in the signed policy.",
    "signed_policy.agent_key": "The agent's key is not the one in the signed manifest.",
    "signed_policy.row_unsigned": "The server, tool, peer, route or model route that would carry the call is "
                                  "configured differently from the signed policy.",
    # a task a person gave
    "task.required": "The organization requires a task from a person for every call; none was named.",
    "task.unsigned": "A task is named only in the agent's own signed request.",
    "task.unknown": "The task named does not exist.",
    "task.ended": "The task named was ended or has expired.",
    "task.before_stop": "The task named was given before the agent was last stopped; lifting the stop does not "
                        "bring it back - a person gives it again.",
    "task.outside": "The call is outside the task named (another agent, or a tool it does not include).",
    # direct calls to AI providers (egress actions)
    "egress.invalid": "The egress action does not name its host correctly.",
    "egress.host_blocked": "The host is blocked in the organization's AI domain catalog.",
    "egress.cloud_not_allowed": "The host is a cloud AI service; the organization allows only self-hosted ones.",
    # egress proxy routes
    "route.invalid": "The proxy action does not describe its request correctly.",
    "route.unknown": "The egress route does not exist or is disabled.",
    "route.method_not_allowed": "The method is not allowed on the route.",
    "route.path_invalid": "The path is malformed (a traversal segment, an encoded separator).",
    "route.path_outside": "The path is outside the route's prefixes.",
    "route.body_too_large": "The body is larger than the route allows.",
    # refused by an executor after an allowed check
    "enforcement.agent_unsigned": "Enforce mode: the agent did not sign the request itself.",
    "enforcement.executor_only": "Enforce mode: only an egress proxy executes actions.",
    "proxy.refused": "The egress proxy refused the call under the signed policy.",
    "gateway.definition_changed": "The tool's definition (or a peer's card) changed upstream since it was "
                                  "approved.",
    "gateway.upstream_unconfirmed": "The upstream could not confirm the tool or card.",
    "gateway.credential_sealed": "The credential is sealed to the egress proxies; the call must go through one.",
    "gateway.arguments_invalid": "The arguments do not fit the tool's input schema.",
    "gateway.state_unreadable": "The gateway could not read the state the tool's call depends on; a call whose "
                                "state is unknown is not run.",
    "gateway.route_unavailable": "No gateway route or enabled AI connection serves the model.",
    # the LLM gateway's own limits
    "provider.not_allowed": "A policy does not allow the AI connection the model is served by.",
    "provider.cloud_not_allowed": "The organization allows only self-hosted AI providers.",
    "rate.limited": "The agent is over its requests-per-minute limit.",
    # anything else: should not occur - a refusal without its own code yet
    "refused.other": "Refused for a reason that has no code of its own.",
}

# argument rule op -> the code of its violation
ARGUMENT_CODES = {
    "equals": "argument.not_equal", "in": "argument.not_in_list", "not_in": "argument.in_denied_list",
    "max": "argument.max_exceeded", "min": "argument.min_not_met", "max_length": "argument.too_long",
    "starts_with": "argument.path_outside", "domain_in": "argument.domain_not_allowed",
    "matches": "argument.pattern_not_matched", "not_matches": "argument.pattern_matched",
}

# how much of a checked value the check's answer repeats (never the evidence)
MAX_VALUE_CHARS = 200


class Refusal(str):
    """A reason that carries its code: `Refusal("task.ended", "task #4 was ended")`."""

    code: str

    def __new__(cls, code: str, text: str):
        assert code in CODES, code
        obj = super().__new__(cls, text)
        obj.code = code
        return obj


def code_of(reason: Any) -> Optional[str]:
    return getattr(reason, "code", None)


def final(decision) -> str:
    """The code a verdict is kept with: its own, or - for a verdict no code
    was given to - "ok" when allowed, "refused.other" otherwise (logged: a
    path that should get a code of its own)."""
    code = getattr(decision, "code", None)
    if code in CODES:
        return code
    if getattr(decision, "result", None) == "allowed":
        return "ok"
    import logging
    logging.getLogger(__name__).warning("verdict without a reason code: %s", getattr(decision, "reason", ""))
    if os.environ.get("PROVENZA_STRICT_REASON_CODES") == "1":    # the tests' check that every path has one
        raise AssertionError(f"verdict without a reason code: {getattr(decision, 'reason', '')!r} ({code!r})")
    return "refused.other"


def without_values(checked: Optional[List[Dict[str, Any]]]) -> Optional[List[Dict[str, Any]]]:
    """The checked-argument summary as it is kept - in the database and the
    evidence: what was checked and how it came out, never the value itself."""
    if not checked:
        return None
    return [{k: v for k, v in c.items() if k != "value"} for c in checked]


def shown_value(actual: Any) -> Dict[str, Any]:
    """The value a check's answer repeats to the caller that sent it: a
    number, a boolean, null or a short string; otherwise only that it was
    left out."""
    if actual is None or isinstance(actual, (bool, int, float)):
        return {"value": actual}
    if isinstance(actual, str) and len(actual) <= MAX_VALUE_CHARS:
        return {"value": actual}
    return {"value_omitted": "too_long" if isinstance(actual, str) else "not_a_scalar"}
