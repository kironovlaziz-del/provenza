from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, ForeignKey, func, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from app.core.database import Base


class DelegationChain(Base):
    """
    One end-to-end delegation flow: a root agent gets a task and may
    hand sub-tasks to other agents, which may hand them further. The
    chain groups every hop and every action that belongs to that
    original task, so the whole tree can be audited, visualized, and
    killed as a unit.

    max_depth_reached is tracked on the chain so the policy engine can
    reject a delegation that would exceed the delegating agent's
    max_delegation_depth without walking the whole hop list each time.
    """

    __tablename__ = "delegation_chains"

    id = Column(Integer, primary_key=True, index=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    root_agent_id = Column(Integer, ForeignKey("agents.id"), nullable=False, index=True)
    root_task = Column(Text)  # description of the originating task
    status = Column(String(20), nullable=False, default="active")  # active, completed, violated, terminated
    total_hops = Column(Integer, nullable=False, default=0)
    max_depth_reached = Column(Integer, nullable=False, default=0)
    started_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True))
    # ASI08 circuit breaker: when/why the chain tripped, and when an admin resumed it
    breaker_tripped_at = Column(DateTime(timezone=True))
    breaker_reset_at = Column(DateTime(timezone=True))
    breaker_details = Column(JSONB)
    # The chain's identity, fixed by its first hop: SHA-256 (hex) of the first
    # hop's canonical payload. That hop is signed before the chain has an id,
    # so right after it the root agent signs a chain.bind statement naming
    # both (app/pvp/chain_bind.py); with it, everything signed later under
    # this chain id leads back to that very hop. NULL: a chain from before.
    root_sha256 = Column(String(64))
    bind_statement = Column(JSONB)        # the canonical statement the root agent signed
    bind_signature = Column(Text)
    bind_pq_signature = Column(Text)
    bind_public_key = Column(Text)        # the keys that verified it (the first hop's signer)
    bind_pq_public_key = Column(Text)
    bound_at = Column(DateTime(timezone=True))


class DelegationHop(Base):
    """
    A single delegation step: from_agent hands a subset of its
    capabilities to to_agent, signed with from_agent's Ed25519 key. The
    signature is what makes the chain verifiable offline (an auditor can
    confirm each hop was authorized by the parent without trusting the
    server).

    delegated_capabilities MUST be a subset of what from_agent itself
    holds in the chain - capability_validator enforces this; a superset
    is a privilege-escalation incident.
    """

    __tablename__ = "delegation_hops"

    id = Column(Integer, primary_key=True, index=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False, index=True)
    chain_id = Column(Integer, ForeignKey("delegation_chains.id", ondelete="CASCADE"), nullable=False, index=True)
    from_agent_id = Column(Integer, ForeignKey("agents.id"), nullable=False)
    to_agent_id = Column(Integer, ForeignKey("agents.id"), nullable=False)
    depth = Column(Integer, nullable=False, default=1)  # hop's depth in the chain (root delegation = 1)
    delegated_capabilities = Column(JSONB)  # subset of the parent's capabilities
    # tools the hop hands over (subset of the parent's tools in the chain);
    # NULL on hops recorded before tools were delegated - the agent's own tools apply
    delegated_tools = Column(JSONB(none_as_null=True))
    task_description = Column(Text)
    expires_at = Column(DateTime(timezone=True))
    signature = Column(Text)  # Ed25519 signature by from_agent
    # The exact canonical payload that was signed, stored so offline
    # verification (in the browser or by an auditor) reconstructs nothing
    # and cannot drift from what the signer actually signed. Without this,
    # a payload field like chain_id (null at root-signing time, a real id
    # afterwards) would make the signature impossible to re-verify.
    signed_payload = Column(JSONB)
    # The public key the signature was verified with, kept on the record so
    # it stays verifiable after the agent changes its key.
    signer_public_key = Column(Text)
    # hybrid signers: the ML-DSA-65 signature over the same bytes, and the key
    pq_signature = Column(Text)
    signer_pq_public_key = Column(Text)
    verified = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class DelegationNonce(Base):
    # Single-use nonces for signed delegations. The unique constraint makes a
    # replayed request fail at the database level, even under concurrency.
    __tablename__ = "delegation_nonces"
    __table_args__ = (
        UniqueConstraint("org_id", "from_agent_id", "nonce", name="uq_delegation_nonce"),
    )

    id = Column(Integer, primary_key=True, index=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False)
    from_agent_id = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    nonce = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)


class ActionNonce(Base):
    # Single-use nonces of signed action requests (/agents/actions/check): a
    # captured request cannot be sent again. Unique per agent; rows older
    # than the freshness window are pruned (pvp.prune_nonces).
    __tablename__ = "action_nonces"
    __table_args__ = (
        UniqueConstraint("agent_id", "nonce", name="uq_action_nonce"),
    )

    id = Column(Integer, primary_key=True)
    org_id = Column(Integer, ForeignKey("organizations.id"), nullable=False)
    agent_id = Column(Integer, ForeignKey("agents.id", ondelete="CASCADE"), nullable=False)
    nonce = Column(String(128), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False, index=True)
