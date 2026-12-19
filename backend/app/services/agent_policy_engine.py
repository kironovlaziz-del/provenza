# Copyright (c) 2026 Laziz Kironov
# Licensed under the Apache License, Version 2.0.
# Part of Provenza — https://github.com/kironovlaziz-del/provenza

"""
Runtime policy engine for agent actions.

Given an agent, the chain it's acting in, and the action it wants to
perform, decide allowed / denied / pending_approval. This is the
gatekeeper every tool/model call passes through.

The check order (cheapest and most fundamental first):
  1. tool allowed for this agent?
  2. model allowed (for model-invoking tools)?
  3. delegation depth within the agent's limit?
  4. the capabilities the tool requires (Tool Registry) within the agent's
     rights in the chain (no escalation mid-chain)?
  5. custom agent policies (JSON rules) - evaluated last, can only
     further restrict.

Returns a Decision (dataclass) with the verdict, a human reason, and -
when denied by escalation/depth - an incident_type so the caller can
raise the right AgentIncident. Pure decision logic: it does NOT write to
the DB (the caller records the action and any incident), which keeps it
unit-testable without a database.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from app.services.capability_validator import escalated_items


ALLOWED = "allowed"
DENIED = "denied"
PENDING_APPROVAL = "pending_approval"


@dataclass
class Decision:
    result: str
    reason: str
    incident_type: Optional[str] = None  # capability_escalation | depth_exceeded | policy_violation
    matched_policy_id: Optional[int] = None
    # what the action needed (Tool Registry), recorded with the check
    required_capabilities: List[str] = field(default_factory=list)
    # the agent reached past a boundary it was given (a tool, model, route or
    # task it has no right to): what automatic containment counts
    # (app/services/containment.py). Not a boundary: the agent being stopped,
    # a chain halted, a tool that changed upstream, a missing approval.
    boundary: bool = False
    # the stable reason code (app/core/reason_codes.py); taken from a
    # Refusal reason when not given, "ok" for an allowed verdict
    code: Optional[str] = None
    # the argument rules checked for the call: [{policy, tool, arg, op,
    # limit, effect, outcome, value | value_omitted}]
    checked: Optional[List[Dict[str, Any]]] = None

    def __post_init__(self):
        if self.code is None:
            from app.core.reason_codes import code_of
            self.code = code_of(self.reason) or ("ok" if self.result == ALLOWED else None)


@dataclass
class ActionContext:
    """Everything the engine needs, passed in by the caller so the engine
    itself stays DB-free."""
    tool_name: Optional[str]
    action_type: Optional[str]
    input_data: Dict[str, Any] = field(default_factory=dict)
    # the capabilities this action requires - derived by the server from the
    # Tool Registry, never declared by the caller
    action_capabilities: List[str] = field(default_factory=list)
    violation: Optional[str] = None  # set by argument rules (ASI02)
    code: Optional[str] = None       # the reason code of the last rule's verdict
    checked: List[Dict[str, Any]] = field(default_factory=list)   # every argument rule checked
    policy: Optional[str] = None     # the name of the policy whose rules are evaluated now
    # who gave the task the call is made for (app/services/task_mandates.py), as the
    # server knows them now: {"role": ..., "email": ...}; None - no task, or not one that counts
    task_giver: Optional[Dict[str, str]] = None


@dataclass
class AgentView:
    """The subset of Agent fields the engine reads (again, so it can be
    tested with plain objects, not ORM rows)."""
    allowed_tools: List[str] = field(default_factory=list)
    allowed_models: List[str] = field(default_factory=list)
    max_delegation_depth: int = 3
    status: str = "active"


@dataclass
class ChainView:
    max_depth_reached: int = 0
    status: str = "active"  # chain status: active, tripped, violated, terminated, completed
    granted_capabilities: List[str] = field(default_factory=list)
    delegation_expires_at: object = None  # datetime or None; None = no time bound
    member: bool = True  # False: the agent is neither the chain's root nor reached by a hop
    root_agent_id: Optional[int] = None
    # a grant on the way to the root no longer holds (services/agent_rights.py): (code, agent id)
    blocked: Optional[tuple] = None


# Tools that invoke a model and therefore trigger the model-allowlist
# check. Kept explicit rather than guessed from the name.
_MODEL_INVOKING_TOOLS = {"openai.chat", "anthropic.messages", "model.invoke", "llm.chat"}
# A call through the LLM gateway: the tool is "llm.<model>", the model's right
# is allowed_models / models.allow, not a tool allow list.
MODEL_ACTION = "model_call"


def _invokes_model(ctx: "ActionContext") -> bool:
    return ctx.action_type == MODEL_ACTION or ctx.tool_name in _MODEL_INVOKING_TOOLS


def _texts(v: Any) -> List[str]:
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def task_from(spec: Any, tool: Optional[str], giver: Optional[Dict[str, str]]):
    """A task_from rule: None when it does not apply or the task's giver is one
    it names; else (effect, why). Malformed rules apply to nothing, as unknown
    rule keys do."""
    from app.core.policy_doc import matches

    if not isinstance(spec, dict) or not tool or not matches(tool, _texts(spec.get("tool_patterns"))):
        return None
    roles = sorted(set(_texts(spec.get("roles"))))
    emails = sorted({e.lower() for e in _texts(spec.get("emails"))})
    if giver is not None and (giver.get("role") in roles or (giver.get("email") or "").lower() in emails):
        return None
    # the addresses themselves are not repeated: the agent reads this reason
    named = "; ".join(x for x in (("roles: " + ", ".join(roles)) if roles else "",
                                  f"e-mail addresses: {len(emails)}" if emails else "") if x) or "nobody"
    given = "no task from a person was named" if giver is None else "the task was given by someone else"
    return ("approval" if spec.get("effect") == "approval" else "deny",
            f"task_from: {given} (the rule names {named})")


def evaluate_custom_rule(rule: Dict[str, Any], ctx: ActionContext) -> str:
    """
    Evaluate one custom JSON policy rule against the action. Returns one
    of: "ok" (rule satisfied), "deny" (rule violated), or "approval"
    (rule requires human approval before the action may proceed).

    Supported rule shapes (intentionally small and explicit - not a
    turing-complete expression evaluator, which would be a security and
    maintenance hazard):

      {"deny_tools": ["stripe.charge", ...]}
          -> "deny" if the action's tool is in the list
      {"allow_only_tools": ["openai.chat", ...]}
          -> "deny" if the action's tool is NOT in the list
      {"deny_action_types": ["api_request"]}
          -> "deny" if action_type is in the list
      {"require_approval_tools": ["stripe.charge", "email.send", ...]}
          -> "approval" if the action's tool is in the list (the action
             is otherwise permitted, but a human must approve it first)
      {"task_from": {"tool_patterns": ["payments.*"], "roles": ["admin"],
                     "emails": ["cfo@example.com"], "effect": "deny"}}
          -> for a matching tool, the call must be made for a task a person
             gave (task mandate) - a person with one of the roles or one of
             the e-mail addresses; otherwise "deny" (or "approval" with
             "effect": "approval"). No task at all does not pass either.

    Pattern versions (fnmatch, "kb.*"), written by the policy hierarchy
    (services/hier_policy.py), one rule set per level:
      allow_only_tool_patterns, deny_tool_patterns,
      require_approval_tool_patterns, allow_only_model_patterns (the model
      of a model-invoking tool)

    Unknown rule keys are ignored, so a typo can't silently block or gate
    everything.
    """
    from app.core.policy_doc import matches
    tool = ctx.tool_name
    ctx.violation = ctx.code = None
    arg_verdict, arg_code = "ok", None

    def verdict(v: str, code: Optional[str]) -> str:
        ctx.code = code
        return v
    if "argument_rules" in rule:
        # ASI02: constraints on WHAT a tool is called with, not just which tool
        from app.services.argument_rules import check_argument_rules
        arg_verdict, ctx.violation, arg_code = check_argument_rules(
            rule.get("argument_rules") or [], tool, ctx.input_data or {}, ctx.checked, ctx.policy
        )
        if arg_verdict == "deny":
            return verdict("deny", arg_code)
    if "deny_tools" in rule:
        if tool in set(rule.get("deny_tools") or []):
            return verdict("deny", "policy.tool_denied")
    # a model call's right is the model allow list, not the tool allow list;
    # deny and approval lists still apply to its tool ("llm.<model>")
    model_call = ctx.action_type == MODEL_ACTION
    if "allow_only_tools" in rule and not model_call:
        if tool not in set(rule.get("allow_only_tools") or []):
            return verdict("deny", "policy.tool_not_allowed")
    if "deny_tool_patterns" in rule:
        if tool and matches(tool, rule.get("deny_tool_patterns") or []):
            return verdict("deny", "policy.tool_denied")
    if "allow_only_tool_patterns" in rule and not model_call:
        if not tool or not matches(tool, rule.get("allow_only_tool_patterns") or []):
            return verdict("deny", "policy.tool_not_allowed")
    if "allow_only_model_patterns" in rule and _invokes_model(ctx):
        model = (ctx.input_data or {}).get("model")
        if model and not matches(str(model), rule.get("allow_only_model_patterns") or []):
            return verdict("deny", "policy.model_not_allowed")
    if "deny_action_types" in rule:
        if ctx.action_type in set(rule.get("deny_action_types") or []):
            return verdict("deny", "policy.action_type_denied")
    if "task_from" in rule:
        found = task_from(rule.get("task_from"), tool, ctx.task_giver)
        if found is not None:
            effect, ctx.violation = found
            return verdict(effect, "approval.task_giver" if effect == "approval" else "policy.task_giver_not_allowed")
    if "require_approval_tools" in rule:
        if tool in set(rule.get("require_approval_tools") or []):
            return verdict("approval", "approval.required")
    if "require_approval_tool_patterns" in rule:
        if tool and matches(tool, rule.get("require_approval_tool_patterns") or []):
            return verdict("approval", "approval.required")
    if arg_verdict == "approval":
        return verdict("approval", arg_code)
    return "ok"


def check_action(
    agent: AgentView,
    chain: ChainView,
    ctx: ActionContext,
    custom_policies: Optional[List[Dict[str, Any]]] = None,
) -> Decision:
    # 0. agent must be active
    if agent.status != "active":
        return Decision(DENIED, f"Agent is {agent.status}, not active", "policy_violation", code="agent.inactive")

    # 0b. the chain must be active. No new incident here: the chain is already
    # stopped, and an incident per refused call would only create a storm.
    if chain.status == "tripped":
        return Decision(DENIED, "Chain halted by the circuit breaker (ASI08); an admin must resume it", None,
                        code="chain.halted")
    if chain.status != "active":
        return Decision(DENIED, f"Chain is {chain.status}; no further actions are allowed", None,
                        code="chain.inactive")
    if not chain.member:
        return Decision(DENIED, "Agent is not part of this delegation chain", "not_in_chain", boundary=True,
                        code="chain.not_member")
    if chain.blocked:
        code, who = chain.blocked
        why = ("is not active" if code == "chain.delegator_inactive"
               else "was stopped after the delegation was made; delegate again")
        return Decision(DENIED, f"A grant on the way to the chain's root no longer holds: agent #{who} {why}",
                        None, code=code)

    # 1. tool allowlist
    if ctx.tool_name and ctx.tool_name not in set(agent.allowed_tools or []):
        return Decision(DENIED, f"Tool '{ctx.tool_name}' is not in the agent's allowed tools",
                        "policy_violation", boundary=True, code="tool.not_allowed")

    # 2. model allowlist (only for model-invoking tools and model calls)
    if _invokes_model(ctx):
        model = ctx.input_data.get("model")
        if model and model not in set(agent.allowed_models or []):
            return Decision(DENIED, f"Model '{model}' is not in the agent's allowed models",
                            "policy_violation", boundary=True, code="model.not_allowed")

    # 3. delegation depth
    if chain.max_depth_reached > agent.max_delegation_depth:
        return Decision(DENIED, "Delegation depth exceeded", "depth_exceeded", boundary=True,
                        code="delegation.depth_exceeded")

    # delegation expiry: an action can't run under a delegation that has
    # already expired (the temporal equivalent of capability escalation).
    if chain.delegation_expires_at is not None:
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        exp = chain.delegation_expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        if now >= exp:
            return Decision(DENIED, "Delegation has expired", "delegation_expired", code="delegation.expired")

    # 4. capability escalation (action must stay within the chain grant)
    escalated = escalated_items(ctx.action_capabilities, chain.granted_capabilities)
    if escalated:
        return Decision(
            DENIED,
            f"Capability escalation detected: {', '.join(escalated)}",
            "capability_escalation",
            boundary=True,
            code="capability.escalation",
        )

    # 5. custom policies (can only further restrict). A deny wins
    # outright; an approval requirement is remembered and applied only if
    # nothing denies the action - so "deny" always beats "needs approval".
    approval = None  # (policy id, reason, code): the first approval requirement found
    ctx.checked = []
    for policy in custom_policies or []:
        rules = policy.get("rules") or {}
        # rules can be a single rule dict or a list of them
        rule_list = rules if isinstance(rules, list) else [rules]
        ctx.policy = str(policy.get("name", policy.get("id")))
        for rule in rule_list:
            verdict = evaluate_custom_rule(rule, ctx)
            if verdict == "deny":
                return Decision(
                    DENIED,
                    f"Blocked by policy '{policy.get('name', policy.get('id'))}'"
                    + (f": {ctx.violation}" if ctx.violation else ""),
                    "policy_violation",
                    matched_policy_id=policy.get("id"),
                    boundary=True,
                    code=ctx.code or "refused.other",
                    checked=list(ctx.checked) or None,
                )
            if verdict == "approval" and approval is None:
                # policies of the hierarchy have no id: a marker, not the id, says "found"
                approval = (policy.get("id"), (
                    f"Action requires human approval per policy "
                    f"'{policy.get('name', policy.get('id'))}'"
                    + (f": {ctx.violation}" if ctx.violation else "")
                ), ctx.code or "approval.required")

    if approval is not None:
        return Decision(PENDING_APPROVAL, approval[1], None, matched_policy_id=approval[0], code=approval[2],
                        checked=list(ctx.checked) or None)

    return Decision(ALLOWED, "Action permitted", checked=list(ctx.checked) or None)
