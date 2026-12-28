from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.agent_signing import (
    SCHEME_CLASSIC, SCHEME_HYBRID, key_fingerprint, normalize_pq_public_key, normalize_public_key,
)
from datetime import datetime
from typing import Optional, List, Dict, Any, Literal


# ---- Agents ----

class AgentCreate(BaseModel):
    name: str
    description: Optional[str] = None
    agent_type: Optional[str] = None  # crewai, langgraph, autogen, custom
    version: Optional[str] = None
    owner_team: Optional[str] = None
    capabilities: Optional[List[str]] = None
    allowed_tools: Optional[List[str]] = None
    allowed_models: Optional[List[str]] = None
    max_delegation_depth: int = 3
    # The agent's own Ed25519 public key (base64 of the 32 raw bytes): the
    # agent makes its keys, the server never holds a private key and cannot
    # sign as the agent.
    public_key: str
    # Hybrid post-quantum key: the agent's ML-DSA-65 public key (base64 of the
    # 1952 raw bytes), registered together with public_key.
    pq_public_key: Optional[str] = None

    @field_validator("public_key")
    @classmethod
    def _public_key(cls, v: str) -> str:
        return normalize_public_key(v)

    @field_validator("pq_public_key")
    @classmethod
    def _pq_public_key(cls, v: Optional[str]) -> Optional[str]:
        return None if v is None else normalize_pq_public_key(v)


class SigningKeyIn(BaseModel):
    """Register (or replace) the agent's own key: Ed25519, plus ML-DSA-65 for
    a hybrid (post-quantum) key."""
    public_key: str
    pq_public_key: Optional[str] = None

    @field_validator("public_key")
    @classmethod
    def _public_key(cls, v: str) -> str:
        return normalize_public_key(v)

    @field_validator("pq_public_key")
    @classmethod
    def _pq_public_key(cls, v: Optional[str]) -> Optional[str]:
        return None if v is None else normalize_pq_public_key(v)


class SigningKeyOut(BaseModel):
    id: int
    public_key: str
    pq_public_key: Optional[str] = None
    fingerprint: str
    origin: str
    scheme: str = SCHEME_CLASSIC
    created_by: Optional[int]
    created_at: datetime
    retired_at: Optional[datetime]

    @model_validator(mode="after")
    def _scheme(self):
        self.scheme = SCHEME_HYBRID if self.pq_public_key else SCHEME_CLASSIC
        return self

    class Config:
        from_attributes = True


class AgentUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    owner_team: Optional[str] = None
    capabilities: Optional[List[str]] = None
    allowed_tools: Optional[List[str]] = None
    allowed_models: Optional[List[str]] = None
    max_delegation_depth: Optional[int] = None
    status: Optional[Literal["active", "suspended", "retired"]] = None


class AgentOut(BaseModel):
    id: int
    org_id: int
    name: str
    description: Optional[str]
    agent_type: Optional[str]
    version: Optional[str]
    owner_user_id: Optional[int]
    owner_team: Optional[str]
    team_id: Optional[int] = None
    role_id: Optional[int] = None
    capabilities: Optional[List[str]]
    allowed_tools: Optional[List[str]]
    allowed_models: Optional[List[str]]
    max_delegation_depth: int
    status: str
    public_key: Optional[str]
    pq_public_key: Optional[str] = None   # ML-DSA-65 half of a hybrid key
    key_origin: Optional[str] = None      # agent | server
    key_fingerprint: Optional[str] = None  # "SHA256:..." over the key(s)
    signature_scheme: Optional[str] = None  # ed25519 | ed25519+ml-dsa-65
    created_at: datetime
    updated_at: Optional[datetime]

    @model_validator(mode="after")
    def _fingerprint(self):
        self.key_fingerprint = key_fingerprint(self.public_key, self.pq_public_key)
        if self.public_key:
            self.signature_scheme = SCHEME_HYBRID if self.pq_public_key else SCHEME_CLASSIC
        return self

    class Config:
        from_attributes = True


class AgentView(AgentOut):
    """An agent as the console lists it: who answers for it and what it did
    lately (services/agent_registry.py: activity). Read only."""

    owner_name: Optional[str] = None
    # its last authenticated call or recorded action, about a minute exact
    last_active_at: Optional[datetime] = None
    actions_7d: int = 0
    denied_7d: int = 0
    waiting: int = 0   # its calls held for a person now


class AgentCreated(AgentOut):
    # Shown ONCE at registration; never returned again.
    api_key: str


# ---- Kill switch ----

class AgentKillRequest(BaseModel):
    reason: Optional[str] = None
    cascade: bool = True


class AgentKillResponse(BaseModel):
    agents_stopped: List[int]
    chains_terminated: int
    event_id: Optional[int] = None


# ---- Delegation ----

class DelegateRequest(BaseModel):
    to_agent_id: int
    task: str
    delegated_capabilities: List[str] = Field(default_factory=list)
    # tools handed over; omitted = the delegating agent's tools in the chain
    # (never more). Part of the signed payload only when present.
    delegated_tools: Optional[List[str]] = Field(default=None, max_length=200)
    chain_id: Optional[int] = None      # None = start a new chain (root delegation)
    signature: Optional[str] = None     # Ed25519 signature by the delegating agent
    # ML-DSA-65 signature over the same bytes - required for hybrid agents
    pq_signature: Optional[str] = Field(default=None, max_length=6000)
    expires_in: Optional[int] = None    # seconds
    # Replay protection - both are part of the signed payload
    nonce: Optional[str] = Field(default=None, min_length=16, max_length=128)
    issued_at: Optional[int] = None     # unix seconds, set by the signing agent


class DelegateResponse(BaseModel):
    chain_id: int
    hop_id: int
    depth: int
    max_depth_remaining: int
    verified: bool
    # the chain's identity: SHA-256 of its first hop's canonical payload. After
    # a delegation that started the chain, the root agent signs it with the
    # chain id (POST /agents/{id}/delegation-chains/{chain_id}/bind)
    chain_root: Optional[str] = None
    # what the receiving agent may actually use: the grant narrowed to its registration
    effective_capabilities: List[str] = Field(default_factory=list)
    effective_tools: List[str] = Field(default_factory=list)


class ChainBindRequest(BaseModel):
    """The root agent's chain.bind statement (docs/agent-signing.md)."""
    chain_root: str = Field(min_length=64, max_length=64)
    nonce: str = Field(min_length=16, max_length=128)
    issued_at: int
    signature: str = Field(max_length=6000)
    pq_signature: Optional[str] = Field(default=None, max_length=6000)


class ChainBindResponse(BaseModel):
    chain_id: int
    chain_root: str
    bound_at: datetime


class HopOut(BaseModel):
    id: int
    from_agent_id: int
    to_agent_id: int
    depth: int
    delegated_capabilities: Optional[List[str]]
    delegated_tools: Optional[List[str]] = None
    expires_at: Optional[datetime] = None
    task_description: Optional[str]
    verified: bool
    created_at: datetime

    class Config:
        from_attributes = True


class ChainOut(BaseModel):
    id: int
    org_id: int
    root_agent_id: int
    root_task: Optional[str]
    status: str
    total_hops: int
    max_depth_reached: int
    started_at: datetime
    completed_at: Optional[datetime]
    breaker_tripped_at: Optional[datetime] = None
    breaker_reset_at: Optional[datetime] = None
    breaker_details: Optional[Dict[str, Any]] = None
    # bound to its first hop (app/pvp/chain_bind.py): root_sha256, and when the
    # root agent signed the chain.bind statement
    root_sha256: Optional[str] = None
    bound_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class ChainDetail(ChainOut):
    hops: List[HopOut] = Field(default_factory=list)


# ---- Actions ----

def _no_declared_capabilities(v):
    if v:
        raise ValueError("action_capabilities is no longer accepted: the capabilities an action needs are "
                         "derived from the Tool Registry (required_capabilities of the matching tool)")
    return v


class ActionCheckRequest(BaseModel):
    agent_id: int
    chain_id: Optional[int] = None
    action_type: str = "tool_call"
    tool_name: str
    input: Dict[str, Any] = Field(default_factory=dict)
    # No longer accepted: what an action needs comes from the Tool Registry
    # (required_capabilities), never from the caller. Kept only to explain
    # the refusal instead of silently ignoring it.
    action_capabilities: List[str] = Field(default_factory=list)
    # ASI04: reported by the agent's runtime, compared with the Tool Registry pins
    tool_version: Optional[str] = Field(default=None, max_length=100)
    tool_digest: Optional[str] = Field(default=None, max_length=100)
    # The agent's signature over PVPActionRequest.signed_payload(): required
    # when the agent calls with its own key (X-Agent-Key).
    nonce: Optional[str] = Field(default=None, min_length=16, max_length=128)
    issued_at: Optional[int] = Field(default=None, ge=0)
    signature: Optional[str] = Field(default=None, max_length=6000)
    pq_signature: Optional[str] = Field(default=None, max_length=6000)
    # the task a person gave that this call is for (signed with the rest)
    mandate_id: Optional[int] = Field(default=None, ge=1, le=2**31 - 1)
    # the state the call depends on, as the agent read it (its hash is signed):
    # an approval is given for the call in exactly this state
    state: Optional[Dict[str, Any]] = None

    @field_validator("action_capabilities")
    @classmethod
    def _refuse_declared(cls, v):
        return _no_declared_capabilities(v)


class ActionCheckResponse(BaseModel):
    decision: str  # allowed, denied, pending_approval
    reason: str
    incident_type: Optional[str] = None
    policy_id: Optional[int] = None
    check_id: Optional[str] = None        # single-use token for /actions/record
    expires_at: Optional[datetime] = None
    permit: Optional[str] = None          # allowed: the signed permit to hand to the tool (JWS)
    # why, for machines (docs/pvp/reason-codes.md), and the argument rules checked, with the values sent
    reason_code: Optional[str] = None
    checked: Optional[List[Dict[str, Any]]] = None
    # the state the call was checked in, by its hash (when it came with one)
    state_sha256: Optional[str] = None


class ActionRecordRequest(BaseModel):
    agent_id: int
    chain_id: Optional[int] = None
    action_type: str = "tool_call"
    tool_name: str
    input: Dict[str, Any] = Field(default_factory=dict)
    output: Optional[Dict[str, Any]] = None
    signature: Optional[str] = None
    pq_signature: Optional[str] = Field(default=None, max_length=6000)  # hybrid agents
    duration_ms: Optional[int] = None
    check_id: Optional[str] = None        # from /actions/check (required for keyed agents)
    action_capabilities: List[str] = Field(default_factory=list)  # refused when non-empty, see ActionCheckRequest

    @field_validator("action_capabilities")
    @classmethod
    def _refuse_declared(cls, v):
        return _no_declared_capabilities(v)


class ActionDenyRequest(BaseModel):
    reason: Optional[str] = None
    # signed when the reviewer's session can sign (see ApprovalDecision)
    statement: Optional[Dict[str, Any]] = None
    signature: Optional[str] = Field(default=None, max_length=200)


class ActionOut(BaseModel):
    id: int
    org_id: int
    chain_id: Optional[int]
    agent_id: int
    action_type: Optional[str]
    tool_name: Optional[str]
    policy_check_result: Optional[str]
    reason: Optional[str]
    reason_code: Optional[str] = None
    duration_ms: Optional[int]
    created_at: datetime
    check_id: Optional[int] = None
    signed_payload: Optional[Dict[str, Any]] = None
    signature: Optional[str] = None

    class Config:
        from_attributes = True


# ---- Agent policies ----

class AgentPolicyCreate(BaseModel):
    name: str
    agent_id: Optional[int] = None  # None = all agents in org
    rules: Dict[str, Any] = Field(default_factory=dict)
    priority: int = 100
    enabled: bool = True

    @field_validator("rules")
    @classmethod
    def _validate_argument_rules(cls, v):
        # catch broken regexes / unknown ops at save time, not during an agent's action
        from app.services.argument_rules import validate_argument_rules
        if isinstance(v, dict) and "argument_rules" in v:
            validate_argument_rules(v["argument_rules"])
        return v


class AgentPolicyOut(BaseModel):
    id: int
    org_id: int
    agent_id: Optional[int]
    name: str
    rules: Optional[Dict[str, Any]]
    priority: int
    enabled: bool
    created_at: datetime

    class Config:
        from_attributes = True


# ---- Incidents ----

class AgentIncidentOut(BaseModel):
    id: int
    org_id: int
    chain_id: Optional[int]
    agent_id: Optional[int]
    incident_type: Optional[str]
    severity: Optional[str]
    details: Optional[Dict[str, Any]]
    resolved: bool
    created_at: datetime

    class Config:
        from_attributes = True


# ---- Governance graph (live map) ----

class GraphNode(BaseModel):
    id: int
    name: str
    agent_type: Optional[str]
    status: str                    # active, suspended, retired
    has_violation: bool = False    # any unresolved incident on this agent
    action_count: int = 0          # recent actions (drives "activity" pulse)


class GraphEdge(BaseModel):
    id: int                        # hop id
    chain_id: int
    from_agent_id: int
    to_agent_id: int
    delegated_capabilities: List[str] = Field(default_factory=list)
    verified: bool = False         # signature present & verified at hop time
    chain_status: str              # active, completed, violated, terminated
    is_violation: bool = False     # this edge's chain is violated


class GovernanceGraph(BaseModel):
    nodes: List[GraphNode] = Field(default_factory=list)
    edges: List[GraphEdge] = Field(default_factory=list)
    generated_at: datetime


class ApprovalDecision(BaseModel):
    """ASI09: the reviewer approves the exact arguments they saw - in the state they saw."""
    input_sha256: str = Field(min_length=64, max_length=64)
    # the state the call came in, as the review showed it (absent: none)
    state_sha256: Optional[str] = Field(default=None, min_length=64, max_length=64)
    confirmation: Optional[str] = Field(default=None, max_length=255)
    # the provenza.approval statement (POST /actions/{id}/statement) and the
    # session key's signature over it (base64 Ed25519)
    statement: Optional[Dict[str, Any]] = None
    signature: Optional[str] = Field(default=None, max_length=200)


class DecisionStatementIn(BaseModel):
    decision: Literal["approved", "denied"]


class KeyRevokeIn(BaseModel):
    reason: str = Field(min_length=3, max_length=500)
    # when the key is known to have been compromised before now: signatures
    # received from this moment on are not trusted (default: from now)
    compromised_since: Optional[datetime] = None


class AgentAssignment(BaseModel):
    """Both are required (null clears): leaving one out must not silently
    take the agent off its role or team."""
    model_config = ConfigDict(extra="forbid")
    team_id: Optional[int]
    role_id: Optional[int]
