from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.pagination import PaginationParams
from app.schemas.pagination import Page
from app.schemas.enrollment import AttestIn, RotateIn
from app.schemas.agent import (
    AgentCreate, AgentUpdate, AgentOut, AgentCreated, AgentView,
    AgentKillRequest, AgentKillResponse,
    DelegateRequest, DelegateResponse, ChainBindRequest, ChainBindResponse, ChainOut, ChainDetail, HopOut,
    ActionCheckRequest, ActionCheckResponse, ActionRecordRequest, ActionDenyRequest, ActionOut,
    AgentPolicyCreate, AgentPolicyOut, AgentIncidentOut,
    GovernanceGraph, KeyRevokeIn, SigningKeyIn, SigningKeyOut, AgentAssignment,
)
from app.services.agent_registry import AgentRegistry
from app.services.delegation_service import DelegationService
from app.services.agent_audit import AgentAudit
from app.services.governance_graph_service import GovernanceGraphService
from app.services.audit_service import AuditService
from app.services import team_admins
from app.models.agent import Agent, AgentPolicy
from app.models.agent_action import AgentIncident
from app.models.user import User, UserRole
from app.api.deps import get_current_user, require_role
from app.pvp.model import PVPActionRecord, PVPActionRequest, PVPChainBind, PVPDelegation
from app.pvp.orchestrator import PVPOrchestrator
from app.pvp import guard as pvp_guard

router = APIRouter()


# ============================ Agents ============================

@router.post("/register", response_model=AgentCreated)
async def register_agent(
    data: AgentCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    """Direct registration with the agent's own public key (no proof that the
    agent holds it) - only where the organization allows it. Otherwise agents
    join with an enrollment token: POST /agent-enrollment/tokens."""
    from app.services.agent_identity import org_settings

    identity = await org_settings(db, current_user.org_id)
    if not identity.get("allow_direct_registration") or identity.get("require_signed_enrollment"):
        from app.core.errors import api_error
        raise api_error(403, "agent.enrollment_required")
    registry = AgentRegistry(db)
    agent, raw_key = await registry.register(current_user.org_id, current_user.id, data)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "agent", agent.id, "registered",
        {"name": agent.name, "agent_type": agent.agent_type},
    )
    return AgentCreated(
        **AgentOut.model_validate(agent).model_dump(),
        api_key=raw_key,
    )


@router.get("/delegation-hops/{hop_id}/verification")
async def hop_verification(
    hop_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Evidence for verifying a hop's signature without this server: the exact
    signed text, the Ed25519 signature and the public key that verified it,
    with that key's fingerprint and origin. A verifier checks the signature
    over `signed_message` and compares the fingerprint (computed on its own
    side) with the one the agent's owner holds - see docs/agent-signing.md.
    """
    from fastapi import HTTPException, status as st
    from app.models.delegation import DelegationHop

    result = await db.execute(
        select(DelegationHop).where(
            DelegationHop.id == hop_id, DelegationHop.org_id == current_user.org_id
        )
    )
    hop = result.scalar_one_or_none()
    if not hop:
        raise HTTPException(status_code=st.HTTP_404_NOT_FOUND, detail="Hop not found")

    reg = AgentRegistry(db)
    from_agent = await reg.get_agent(hop.from_agent_id, current_user.org_id)
    return await _evidence(db, "delegation_hop", hop.id, from_agent, hop.signed_payload, hop.signature,
                           hop.signer_public_key, bool(hop.verified),
                           pq_signature=hop.pq_signature, signer_pq_public_key=hop.signer_pq_public_key,
                           signed_at=hop.created_at)


async def _evidence(db, kind: str, record_id: int, agent, signed_payload, signature, signer_public_key,
                    server_verified: bool, pq_signature=None, signer_pq_public_key=None, signed_at=None) -> dict:
    """One self-contained, offline-verifiable evidence object (also what the
    UI offers as a download)."""
    from app.core.agent_signing import canonical_text, key_fingerprint, scheme_of
    from app.models.agent import AgentSigningKey

    # Only the key recorded when the signature was verified - never "the
    # agent's current key", which may not be the one that signed.
    key = signer_public_key
    origin = None
    if key:
        row = (await db.execute(
            select(AgentSigningKey).where(AgentSigningKey.public_key == key)
            .order_by(AgentSigningKey.created_at.desc()).limit(1)
        )).scalar_one_or_none()
        origin = row.origin if row else agent.key_origin
    from app.services import key_revocation

    rev = await key_revocation.for_signer(db, agent.org_id, key, signer_pq_public_key)
    return {
        "format": "provenza-signature-evidence/1",
        "record": kind,
        "record_id": record_id,
        "hop_id": record_id if kind == "delegation_hop" else None,
        "agent_id": agent.id,
        "agent_name": agent.name,
        "has_signature": bool(signature),
        # "ed25519", or "ed25519+ml-dsa-65" (hybrid: BOTH signatures must verify)
        "algorithm": scheme_of(signer_pq_public_key) if key else None,
        "signed_payload": signed_payload,
        # The exact ASCII text that was signed (canonical JSON). Verify the
        # signature over these bytes; do not re-serialize signed_payload.
        "signed_message": canonical_text(signed_payload) if signed_payload is not None else None,
        "signature": signature,
        "public_key": key,
        "pq_signature": pq_signature if signer_pq_public_key else None,
        "pq_public_key": signer_pq_public_key,
        # over the raw Ed25519 key, followed by the raw ML-DSA-65 key if hybrid
        "key_fingerprint": key_fingerprint(key, signer_pq_public_key),
        # The server's statement about where the key was made: "agent" = the
        # agent registered only the public key; "server" = generated here at
        # registration. A claim, like server_verified - not something a
        # verifier can check from the evidence itself.
        "key_origin": origin,
        "server_verified": server_verified,
        # when the server received the record - what revocation is judged against
        "signed_at": signed_at.isoformat() if signed_at else None,
        # the signing key's entry in the revocation list, if any; a signature
        # received at or after untrusted_from is not trusted even if it verifies
        "revocation": key_revocation.out(rev) if rev else None,
        "trusted": bool(server_verified and key_revocation.trusted_at(rev, signed_at)),
    }


@router.get("/actions/{action_id}/verification")
async def action_verification(
    action_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Same evidence as for a delegation hop, for a recorded agent action."""
    from fastapi import HTTPException, status as st
    from app.models.agent_action import AgentAction

    action = (await db.execute(
        select(AgentAction).where(AgentAction.id == action_id, AgentAction.org_id == current_user.org_id)
    )).scalar_one_or_none()
    if not action:
        raise HTTPException(status_code=st.HTTP_404_NOT_FOUND, detail="Action not found")
    agent = await AgentRegistry(db).get_agent(action.agent_id, current_user.org_id)
    return await _evidence(db, "agent_action", action.id, agent, action.signed_payload, action.signature,
                           action.signer_public_key,
                           bool(action.signature and action.signed_payload and action.signer_public_key),
                           pq_signature=action.pq_signature, signer_pq_public_key=action.signer_pq_public_key,
                           signed_at=action.created_at)


@router.post("/{agent_id}/signing-key", response_model=AgentOut)
async def set_signing_key(
    agent_id: int,
    data: SigningKeyIn,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    """
    Register the agent's own public key - Ed25519, plus ML-DSA-65 for a
    hybrid post-quantum key (the agent keeps the private keys; the server
    never sees them). Replaces the current key - e.g. moving
    off a server-generated one. Records already signed keep verifying with
    the key that signed them; the change is audited with both fingerprints.

    Nothing proves the agent holds this key, so this is allowed only where
    the organization allows direct registration. Otherwise: the agent
    rotates itself (/{agent_id}/signing-key/challenge + /rotate), or an admin
    issues a re-key enrollment token (purpose "rekey").
    """
    from app.services.agent_identity import org_settings

    identity = await org_settings(db, current_user.org_id)
    if not identity.get("allow_direct_registration") or identity.get("require_signed_enrollment"):
        from app.core.errors import api_error
        raise api_error(403, "agent.proof_required")
    agent, previous = await AgentRegistry(db).set_signing_key(agent_id, current_user.org_id,
                                                              data.public_key, current_user.id,
                                                              pq_public_key=data.pq_public_key)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "agent", agent.id, "signing_key_set",
        {"previous_fingerprint": previous, "fingerprint": AgentOut.model_validate(agent).key_fingerprint},
    )
    return agent


async def _self_agent(request, agent_id: int, current_user: User):
    """Key rotation is the agent's own act: only with its own key (X-Agent-Key)."""
    from fastapi import HTTPException

    agent = getattr(request.state, "agent", None)
    if agent is None or agent.id != agent_id or agent.org_id != current_user.org_id:
        raise HTTPException(status_code=403, detail="agent_identity.agent_key_required: an agent rotates its own "
                                                    "key, authenticated with its own key (X-Agent-Key)")
    return agent


@router.post("/{agent_id}/signing-key/challenge")
async def rotation_challenge(
    agent_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """A fresh single-use challenge for rotating the agent's signing key."""
    from app.services import enrollment

    agent = await AgentRegistry(db).get_agent((await _self_agent(request, agent_id, current_user)).id,
                                              current_user.org_id)
    return await enrollment.rotation_challenge(db, agent)


@router.post("/{agent_id}/signing-key/rotate", response_model=AgentOut)
async def rotate_signing_key(
    agent_id: int,
    data: RotateIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Rotate to a new signing key: the rotation statement (challenge, old
    fingerprint, new keys) signed by the CURRENT key - consent - and by the
    NEW key - possession (services/enrollment.py)."""
    from app.services import enrollment

    agent = await AgentRegistry(db).get_agent((await _self_agent(request, agent_id, current_user)).id,
                                              current_user.org_id)
    return await enrollment.rotate(
        db, agent, new_public_key=data.new_public_key, new_pq_public_key=data.new_pq_public_key,
        challenge_value=data.challenge, old_signature=data.old_signature, old_pq_signature=data.old_pq_signature,
        new_signature=data.new_signature, new_pq_signature=data.new_pq_signature)


ATTEST_LIMIT = 30    # challenges + attempts per agent ...
ATTEST_WINDOW = 600  # ... per 10 minutes (an agent attests every few minutes at most)


@router.post("/{agent_id}/attestation/challenge")
async def attestation_challenge(
    agent_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """A fresh single-use challenge for proving where the agent runs
    (services/attestation.py). Only the agent itself, with its own key."""
    from app.core import rate_limit
    from app.services import attestation

    agent = await AgentRegistry(db).get_agent((await _self_agent(request, agent_id, current_user)).id,
                                              current_user.org_id)
    # counted only once the caller is the agent itself: nobody else can use up its budget
    rate_limit.enforce(request, scope="attest", limit=ATTEST_LIMIT, window_seconds=ATTEST_WINDOW,
                       extra_key=f"agent:{agent.org_id}:{agent.id}")
    return await attestation.challenge(db, agent)


@router.post("/{agent_id}/attestation")
async def attest(
    agent_id: int,
    data: AttestIn,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """The agent's evidence, signed with its key over the challenge. Answers
    200 with ok true/false and the reason; every attempt is recorded and
    audited (refusals before the evidence is checked too)."""
    from app.core import rate_limit
    from app.services import attestation

    agent = await AgentRegistry(db).get_agent((await _self_agent(request, agent_id, current_user)).id,
                                              current_user.org_id)
    # counted only once the caller is the agent itself: nobody else can use up its budget
    rate_limit.enforce(request, scope="attest", limit=ATTEST_LIMIT, window_seconds=ATTEST_WINDOW,
                       extra_key=f"agent:{agent.org_id}:{agent.id}")
    result = await attestation.attest(db, agent, challenge_value=data.challenge, kind=data.kind,
                                      evidence=data.evidence, signature=data.signature,
                                      pq_signature=data.pq_signature)
    await AuditService(db).log(current_user.org_id, None, "agent", agent_id,
                               "attested" if result["ok"] else "attestation_failed",
                               {k: result[k] for k in ("id", "policy", "kind", "ok", "reason", "identity",
                                                       "valid_until")})
    return result


@router.get("/{agent_id}/signing-keys", response_model=List[SigningKeyOut])
async def list_signing_keys(
    agent_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Every signing key the agent has had, newest first."""
    return await AgentRegistry(db).signing_keys(agent_id, current_user.org_id)


@router.get("/key-revocations")
async def key_revocations(
    agent_id: Optional[int] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """The organization's revocation list of agent signing keys (append-only;
    every entry is also an audit record - entity "agent_key_revocation" - so
    an audit proof shows it is part of the signed log)."""
    from app.services import key_revocation

    return [key_revocation.out(r) for r in await key_revocation.list_for(db, current_user.org_id, agent_id)]


@router.post("/{agent_id}/signing-keys/{key_id}/revoke")
async def revoke_signing_key(
    agent_id: int,
    key_id: int,
    data: KeyRevokeIn,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    """Revoke one of the agent's signing keys. Revoking the current key leaves
    the agent without one until it registers a new key."""
    from app.services import key_revocation

    rev = await key_revocation.revoke(db, current_user.org_id, agent_id, key_id, current_user.id,
                                      data.reason, data.compromised_since)
    return key_revocation.out(rev)


@router.get("/graph", response_model=GovernanceGraph)
async def governance_graph(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    The live governance map in one query: agents (nodes) with status,
    violation, and recent-activity annotations; delegation hops (edges)
    with verification and violation state. Polled by the graph UI.
    """
    graph = await GovernanceGraphService(db).build(current_user.org_id)
    return graph


@router.get("/gateway-tools")
async def gateway_tools(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """The tool names an agent can be given through Provenza's gateways - the
    tools of the MCP servers (usable: approved, definition unchanged) and the
    enabled HTTP tools - so the console can say when a name in an agent's
    rights matches none of them (a typo, or a tool not approved yet). An agent
    may also hold names of tools it runs itself: those are not listed here."""
    from app.models.http_tool import HttpTool
    from app.models.mcp import MCPServer, MCPTool
    from app.pvp.mcp_gateway import MCPGateway

    org_id = current_user.org_id
    usable = {t.exposed_name for t, _ in await MCPGateway(db)._approved(org_id)}
    rows = (await db.execute(
        select(MCPTool.exposed_name).join(MCPServer, MCPServer.id == MCPTool.server_id)
        .where(MCPTool.org_id == org_id, MCPTool.removed_at.is_(None), MCPServer.enabled.is_(True))
    )).scalars().all()
    tools = [{"name": n, "kind": "mcp", "usable": n in usable} for n in sorted(set(rows))]
    http = (await db.execute(select(HttpTool.name).where(HttpTool.org_id == org_id, HttpTool.enabled.is_(True)))
            ).scalars().all()
    tools += [{"name": n, "kind": "http", "usable": True} for n in sorted(set(http))]
    return {"tools": tools}


@router.get("/", response_model=Page[AgentView])
async def list_agents(
    pagination: PaginationParams = Depends(),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    registry = AgentRegistry(db)
    items, total = await registry.list_agents(current_user.org_id, pagination.skip, pagination.limit)
    return Page(items=await registry.views(current_user.org_id, items), total=total,
                skip=pagination.skip, limit=pagination.limit)


_MANIFEST_READERS = (UserRole.admin, UserRole.approver, UserRole.auditor, UserRole.compliance)


async def _manifest(request: Request, agent_id: int, db: AsyncSession, user: User):
    from app.services import agent_manifest

    agent = await AgentRegistry(db).get_agent(agent_id, user.org_id)
    try:
        rec = await agent_manifest.current(db, agent, str(request.base_url), user.id)
    except agent_manifest.ManifestUnavailable:
        raise HTTPException(status_code=503, detail="agent_manifest.unavailable")
    except agent_manifest.AgentNotActive as e:
        from app.core.errors import api_error
        raise api_error(409, "agent_manifest.agent_not_active", status=str(e))
    await db.commit()
    return rec


@router.get("/{agent_id}/manifest")
async def get_agent_manifest(
    request: Request,
    agent_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*_MANIFEST_READERS)),
):
    """The agent's Agent Manifest (AgenTrust v0.2, composition-only): signed
    by the organization's audit key, checkable offline with the agent-manifest
    SDK. Issued again when what it binds changes (app/services/agent_manifest.py)."""
    from app.services import agent_manifest, audit_proofs, manifest_revocation

    rec = await _manifest(request, agent_id, db, current_user)
    key = await agent_manifest.signing_key_of(db, rec)
    return agent_manifest.out(rec, key, await manifest_revocation.status(db, rec.manifest_id),
                              await audit_proofs.certificate(db, key))


@router.get("/{agent_id}/manifest.cose")
async def get_agent_manifest_cose(
    request: Request,
    agent_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(*_MANIFEST_READERS)),
):
    """The same manifest as its COSE envelope, as `manifest verify` reads it."""
    from fastapi.responses import Response

    rec = await _manifest(request, agent_id, db, current_user)
    return Response(rec.envelope, media_type="application/cose",
                    headers={"Content-Disposition": f'attachment; filename="agent-{agent_id}-manifest.cose"'})


@router.get("/{agent_id}", response_model=AgentView)
async def get_agent(
    agent_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    registry = AgentRegistry(db)
    agent = await registry.get_agent(agent_id, current_user.org_id)
    return (await registry.views(current_user.org_id, [agent]))[0]


class OwnerIn(BaseModel):
    owner_user_id: int


@router.put("/{agent_id}/owner", response_model=AgentOut)
async def change_agent_owner(
    agent_id: int,
    data: OwnerIn,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    """The person accountable for the agent: an active administrator of the
    organization. An agent without one is disarmed (services/offboarding.py);
    giving it an owner does not switch it back on - a new key and
    reactivation stay separate decisions."""
    from app.services.offboarding import change_owner

    return await change_owner(db, current_user, agent_id, data.owner_user_id)


@router.put("/{agent_id}", response_model=AgentOut)
async def update_agent(
    agent_id: int,
    data: AgentUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    registry = AgentRegistry(db)
    was = (await registry.get_agent(agent_id, current_user.org_id)).status
    agent = await registry.update_agent(agent_id, current_user.org_id, data)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "agent", agent_id, "updated",
        data.model_dump(exclude_unset=True),
    )
    if agent.status == "retired" and was != "retired":
        from app.services import kill_switch

        # its own stop has nothing left to hold: it ends, recorded like a lift
        for event in await kill_switch.end_for_retired(db, current_user.org_id, current_user.id, agent_id):
            await AuditService(db).log(current_user.org_id, current_user.id, "kill_switch", event.id, "lifted", {
                "scope": event.scope, "reason": event.lift_reason, "retired": True,
                "restored": [], "kept": [], "skipped": [a["id"] for a in (event.lift_result or {}).get("skipped") or []],
            })
            await kill_switch.notify(db, event, lifted=True)
        await db.refresh(agent)
    return agent


@router.put("/{agent_id}/assignment", response_model=AgentOut)
async def assign_agent(
    agent_id: int,
    data: AgentAssignment,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    """Put the agent in a team and give it a role template (null clears either).
    With a role, the agent's rights become the role's and follow it."""
    from app.services import teams

    agent = await AgentRegistry(db).get_agent(agent_id, current_user.org_id)
    before = {"team_id": agent.team_id, "role_id": agent.role_id}
    await teams.assign(db, current_user.org_id, agent, data.team_id, data.role_id)
    from app.services import kill_switch

    held = await kill_switch.hold_new_agent(db, agent)  # moved into a stopped team: it stops too
    await AuditService(db).log(current_user.org_id, current_user.id, "agent", agent_id, "assignment_changed",
                               {"before": before, "after": {"team_id": agent.team_id, "role_id": agent.role_id},
                                **({"kill_switch_event_id": held.id} if held else {})})
    await db.refresh(agent)
    return agent


@router.post("/{agent_id}/kill", response_model=AgentKillResponse)
async def kill_agent(
    agent_id: int,
    data: AgentKillRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    """Stop one agent: a kill-switch event at agent level (see /kill-switch),
    without a signature. POST /kill-switch/events also takes a signed one."""
    from app.services import kill_switch

    reg = AgentRegistry(db)
    stopped, terminated = await reg.kill_agent(
        agent_id, current_user.org_id, data.reason, data.cascade, user_id=current_user.id, commit=False
    )  # committed with its audit record
    event = reg.last_event
    await AuditService(db).log(
        current_user.org_id, current_user.id, "agent", agent_id, "killed",
        {"reason": data.reason, "cascade": data.cascade, "chains_terminated": terminated,
         "kill_switch_event_id": event.id, "signed": event.engage_proof is not None},
    )
    await kill_switch.notify(db, event, lifted=False)
    return AgentKillResponse(agents_stopped=stopped, chains_terminated=terminated, event_id=event.id)


# ========================= Delegation =========================

def _pvp(model, **fields):
    """A REST body as a PVP message (the orchestrator speaks nothing else).
    A body PVP refuses is a 422, like any other validation error; the
    refused input is not echoed back."""
    from fastapi.exceptions import RequestValidationError
    from pydantic import ValidationError

    try:
        return model(**fields)
    except ValidationError as e:
        raise RequestValidationError([
            {**err, "loc": ("body", *err["loc"])}
            for err in e.errors(include_url=False, include_context=False, include_input=False)
        ])


@router.post("/{agent_id}/delegate", response_model=DelegateResponse)
async def delegate(
    agent_id: int,
    data: DelegateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Record a delegation from `agent_id` to `to_agent_id`. If a signature
    is supplied, it is verified against the delegating agent's public key
    over the canonical delegation payload; an invalid signature is
    rejected before any chain state changes (app/pvp/orchestrator.py).
    """
    await pvp_guard.admit(
        request, db, current_user, protocol="rest", route="delegation",
        identifiers={"delegated_capabilities": list(data.delegated_capabilities or []),
                     "delegated_tools": list(data.delegated_tools or [])},
        values={"task": data.task},
    )
    d = _pvp(
        PVPDelegation, from_agent_id=agent_id, to_agent_id=data.to_agent_id, task=data.task,
        delegated_capabilities=data.delegated_capabilities or [], delegated_tools=data.delegated_tools,
        chain_id=data.chain_id, nonce=data.nonce, issued_at=data.issued_at, expires_in=data.expires_in,
        signature=data.signature, pq_signature=data.pq_signature,
    )
    out = await PVPOrchestrator(db).delegate(current_user.org_id, d)
    return DelegateResponse(
        chain_id=out.chain.id, hop_id=out.hop.id, depth=out.hop.depth,
        max_depth_remaining=out.max_depth_remaining, verified=out.verified,
        effective_capabilities=out.effective_capabilities, effective_tools=out.effective_tools,
        chain_root=out.chain.root_sha256,
    )


@router.post("/{agent_id}/delegation-chains/{chain_id}/bind", response_model=ChainBindResponse)
async def bind_chain(
    agent_id: int,
    chain_id: int,
    data: ChainBindRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    The root agent's chain.bind statement: chain `chain_id` is the chain its
    first hop, with SHA-256 `chain_root`, started - signed with the key that
    signed that hop (app/pvp/chain_bind.py). The SDKs send it on their own
    after a delegation that started a chain.
    """
    await pvp_guard.admit(request, db, current_user, protocol="rest", route="delegation",
                          identifiers={}, values={})
    b = _pvp(PVPChainBind, agent_id=agent_id, chain_id=chain_id, chain_root=data.chain_root, nonce=data.nonce,
             issued_at=data.issued_at, signature=data.signature, pq_signature=data.pq_signature)
    chain = await PVPOrchestrator(db).bind_chain(current_user.org_id, b)
    return ChainBindResponse(chain_id=chain.id, chain_root=chain.root_sha256, bound_at=chain.bound_at)


@router.get("/delegation-chains/", response_model=Page[ChainOut])
async def list_chains(
    pagination: PaginationParams = Depends(),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    items, total = await DelegationService(db).list_chains(
        current_user.org_id, pagination.skip, pagination.limit
    )
    return Page(items=items, total=total, skip=pagination.skip, limit=pagination.limit)


@router.get("/delegation-chains/{chain_id}", response_model=ChainDetail)
async def get_chain(
    chain_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    detail = await DelegationService(db).get_chain_detail(chain_id, current_user.org_id)
    chain = detail["chain"]
    return ChainDetail(
        **ChainOut.model_validate(chain).model_dump(),
        hops=[HopOut.model_validate(h) for h in detail["hops"]],
    )


# ========================== Actions ==========================

@router.get("/actions/{action_id}/decision")
async def action_decision(
    action_id: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Where a held call stands, for the agent that made it (its own key) or
    the organization's users: pending_approval, approved, denied or expired.
    An approved call runs when the agent makes exactly the same call again,
    once, before redeemable_until (app/pvp/approvals.py)."""
    from fastapi import HTTPException, status as st
    from app.models.agent_action import AgentAction
    from app.models.approval import AgentActionApproval
    from app.pvp import approvals

    action = (await db.execute(
        select(AgentAction).where(AgentAction.id == action_id, AgentAction.org_id == current_user.org_id)
    )).scalar_one_or_none()
    acting_agent = getattr(request.state, "agent", None)
    if not action or (acting_agent is not None and action.agent_id != acting_agent.id):
        raise HTTPException(status_code=st.HTTP_404_NOT_FOUND, detail="Action not found")
    approval = (await db.execute(
        select(AgentActionApproval).where(AgentActionApproval.action_id == action.id)
    )).scalar_one_or_none()
    if approval is None:
        state = action.policy_check_result
    else:
        state = approval.decision
    until = approvals.redeemable_until(approval) if approval is not None else None
    return {
        "action_id": action.id,
        "decision": state,
        "decided_at": approval.decided_at if approval is not None else None,
        "used": bool(approval is not None and approval.redeemed_at is not None),
        "redeemable_until": until,
        # "state_changed": the call came again in another state than it was
        # approved in - the approval is void; the call waits for a person again
        "void_reason": approval.void_reason if approval is not None else None,
    }


@router.post("/actions/check", response_model=ActionCheckResponse)
async def check_action_endpoint(
    data: ActionCheckRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Run the policy engine for a proposed action and issue a single-use
    check_id bound to exactly this action (agent, chain, tool, input hash,
    capabilities, verdict). /actions/record must present it, so what gets
    recorded is provably the action that was checked.
    """
    await pvp_guard.admit(
        request, db, current_user, protocol="rest", route="action.request",
        identifiers={"tool_name": data.tool_name, "action_type": data.action_type},
        values={"input": data.input} if data.state is None else {"input": data.input, "state": data.state},
    )
    req = _pvp(
        PVPActionRequest, agent_id=data.agent_id, chain_id=data.chain_id, action_type=data.action_type,
        tool_name=data.tool_name, input=data.input, tool_version=data.tool_version, tool_digest=data.tool_digest,
        nonce=data.nonce, issued_at=data.issued_at, signature=data.signature, pq_signature=data.pq_signature,
        mandate_id=data.mandate_id, state=data.state,
    )
    # the agent itself (its own key) must sign; a user session acting for an
    # agent - only where the organization relaxed that - cannot
    acting_agent = getattr(request.state, "agent", None)
    from app.pvp import enforcement

    # enforce mode: the REST path observes - no permit; an enforcement point executes
    observe = await enforcement.enforced(db, current_user.org_id)
    chk = await PVPOrchestrator(db).check(current_user.org_id, req, require_signature=acting_agent is not None,
                                          permit=not observe)
    return ActionCheckResponse(
        decision=chk.decision, reason=chk.reason + (enforcement.OBSERVATION if observe else ""),
        incident_type=chk.incident_type, policy_id=chk.policy_id,
        check_id=chk.check_id, expires_at=datetime.fromtimestamp(chk.expires_at, tz=timezone.utc),
        permit=chk.permit, reason_code=chk.reason_code, checked=chk.checked, state_sha256=chk.state_sha256,
    )


@router.post("/actions/record", response_model=ActionOut)
async def record_action_endpoint(
    data: ActionRecordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Persist an action together with its policy verdict.

    Agents with a registered key (every agent created via /register) must:
      1. call /actions/check first and receive a single-use check_id,
      2. present that check_id here, for exactly the same action,
      3. sign {check_id, agent_id, chain_id, action_type, tool_name,
         input_sha256, output_sha256} with their Ed25519 key.
    The stored verdict is the one issued at check time. Recording a
    different action than the checked one raises an `action_mismatch`
    incident. Keyless agents keep the cooperative path (verdict computed
    here, from the capabilities the Tool Registry requires).
    """
    await pvp_guard.admit(
        request, db, current_user, protocol="rest", route="action.record",
        identifiers={"tool_name": data.tool_name, "action_type": data.action_type},
        values={"input": data.input, "output": data.output},
    )
    rec = _pvp(
        PVPActionRecord, agent_id=data.agent_id, chain_id=data.chain_id, action_type=data.action_type,
        tool_name=data.tool_name, input=data.input, output=data.output, duration_ms=data.duration_ms,
        check_id=data.check_id, signature=data.signature, pq_signature=data.pq_signature,
    )
    return await PVPOrchestrator(db).record(current_user.org_id, rec)


@router.get("/actions/", response_model=Page[ActionOut])
async def list_actions(
    chain_id: Optional[int] = None,
    agent_id: Optional[int] = None,
    result: Optional[str] = None,
    pagination: PaginationParams = Depends(),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    items, total = await AgentAudit(db).list_actions(
        current_user.org_id, chain_id, agent_id, result, pagination.skip, pagination.limit
    )
    return Page(items=items, total=total, skip=pagination.skip, limit=pagination.limit)


from app.schemas.agent import ApprovalDecision, DecisionStatementIn  # noqa: E402  (ASI09)
from app.services.agent_approval_service import AgentApprovalService  # noqa: E402


@router.get("/approvals/pending")
async def pending_approvals(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin, UserRole.approver)),
):
    """Actions waiting for a human, oldest first. Expired ones are denied first."""
    return await AgentApprovalService(db).pending(current_user.org_id, team_admins.only(current_user))


@router.get("/actions/{action_id}/review")
async def review_action(
    action_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin, UserRole.approver)),
):
    """Everything a reviewer needs, with server-verified facts kept apart from
    text written by agents (ASI09)."""
    return await AgentApprovalService(db).review(current_user.org_id, action_id, current_user)


@router.post("/actions/{action_id}/statement")
async def decision_statement(
    action_id: int,
    data: DecisionStatementIn,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin, UserRole.approver)),
):
    """The statement to sign with the session key, then send with the
    decision (docs/pvp/edge.md, section 3). Valid for five minutes."""
    return {"statement": await AgentApprovalService(db).statement(current_user.org_id, action_id, current_user,
                                                                  data.decision)}


@router.post("/actions/{action_id}/approve", response_model=ActionOut)
async def approve_action(
    action_id: int,
    data: ApprovalDecision,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin, UserRole.approver)),
):
    service = AgentApprovalService(db)
    result = await service.approve(current_user.org_id, action_id, current_user,
                                   data.input_sha256, data.confirmation, data.statement, data.signature,
                                   state_sha256=data.state_sha256)
    details = {"input_sha256": data.input_sha256, "signed_in_session": (data.statement or {}).get("session_id"),
               **result}
    if data.state_sha256 is not None:
        details["state_sha256"] = data.state_sha256
    await AuditService(db).log(current_user.org_id, current_user.id, "agent_action", action_id, "approved", details)
    return await service._action(current_user.org_id, action_id)


@router.post("/actions/{action_id}/deny", response_model=ActionOut)
async def deny_action(
    action_id: int,
    data: ActionDenyRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin, UserRole.approver)),
):
    service = AgentApprovalService(db)
    await service.deny(current_user.org_id, action_id, current_user, None, data.reason,
                       data.statement, data.signature)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "agent_action", action_id, "denied",
        {"reason": data.reason, "signed": data.statement is not None},
    )
    return await service._action(current_user.org_id, action_id)

@router.post("/policies/", response_model=AgentPolicyOut)
async def create_agent_policy(
    data: AgentPolicyCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin)),
):
    policy = AgentPolicy(
        org_id=current_user.org_id,
        agent_id=data.agent_id,
        name=data.name,
        rules=data.rules,
        priority=data.priority,
        enabled=data.enabled,
        created_by=current_user.id,
    )
    db.add(policy)
    await db.commit()
    await db.refresh(policy)
    await AuditService(db).log(
        current_user.org_id, current_user.id, "agent_policy", policy.id, "created",
        {"name": policy.name, "agent_id": policy.agent_id},
    )
    return policy


@router.get("/policies/", response_model=Page[AgentPolicyOut])
async def list_agent_policies(
    pagination: PaginationParams = Depends(),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from sqlalchemy import func as sqlfunc
    base = select(AgentPolicy).where(AgentPolicy.org_id == current_user.org_id)
    total = await db.scalar(select(sqlfunc.count()).select_from(base.subquery()))
    result = await db.execute(
        base.order_by(AgentPolicy.priority.desc()).offset(pagination.skip).limit(pagination.limit)
    )
    return Page(items=list(result.scalars().all()), total=int(total or 0),
                skip=pagination.skip, limit=pagination.limit)


# ========================== Incidents ==========================

@router.get("/incidents/escalation-summary")
async def escalation_summary(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Per-agent count of capability-escalation attempts, worst first.
    Answers 'which sub-agent keeps trying to escalate?' — the repeat-offender
    view. A high count is a candidate for auto-review or kill-switch."""
    from sqlalchemy import func as sqlfunc
    result = await db.execute(
        select(
            AgentIncident.agent_id,
            sqlfunc.count().label("attempts"),
            sqlfunc.max(AgentIncident.created_at).label("last_attempt"),
        )
        .where(
            AgentIncident.org_id == current_user.org_id,
            AgentIncident.incident_type == "capability_escalation",
        )
        .group_by(AgentIncident.agent_id)
        .order_by(sqlfunc.count().desc())
    )
    rows = result.all()
    return {
        "agents": [
            {"agent_id": r.agent_id, "attempts": int(r.attempts),
             "last_attempt": r.last_attempt.isoformat() if r.last_attempt else None}
            for r in rows
        ]
    }


@router.get("/incidents/types")
async def agent_incident_types(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Every kind of agent incident this organization has, with counts - so a
    list can filter on all of them, not on a fixed few (a critical
    action_mismatch must not be invisible)."""
    from sqlalchemy import Integer, cast, func as sqlfunc
    rows = (await db.execute(
        select(AgentIncident.incident_type, sqlfunc.count().label("total"),
               sqlfunc.sum(cast(AgentIncident.resolved == False, Integer)).label("unresolved"))  # noqa: E712
        .where(AgentIncident.org_id == current_user.org_id)
        .group_by(AgentIncident.incident_type).order_by(AgentIncident.incident_type))).all()
    return [{"incident_type": r.incident_type, "total": int(r.total), "unresolved": int(r.unresolved or 0)}
            for r in rows]


@router.get("/incidents/", response_model=Page[AgentIncidentOut])
async def list_agent_incidents(
    pagination: PaginationParams = Depends(),
    incident_type: str | None = None,
    severity: str | None = None,
    agent_id: int | None = None,
    unresolved_only: bool = False,
    # only of the agents in the teams this person administers (services/team_admins.py)
    my_teams: bool = False,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from sqlalchemy import func as sqlfunc
    base = select(AgentIncident).where(AgentIncident.org_id == current_user.org_id)
    if my_teams:
        base = base.where(AgentIncident.agent_id.in_(select(Agent.id).where(
            Agent.team_id.in_(await team_admins.teams_of(db, current_user)))))
    if incident_type:
        base = base.where(AgentIncident.incident_type == incident_type)
    if severity:
        base = base.where(AgentIncident.severity == severity)
    if agent_id is not None:
        base = base.where(AgentIncident.agent_id == agent_id)
    if unresolved_only:
        base = base.where(AgentIncident.resolved == False)  # noqa: E712
    total = await db.scalar(select(sqlfunc.count()).select_from(base.subquery()))
    result = await db.execute(
        base.order_by(AgentIncident.created_at.desc()).offset(pagination.skip).limit(pagination.limit)
    )
    return Page(items=list(result.scalars().all()), total=int(total or 0),
                skip=pagination.skip, limit=pagination.limit)


class AgentIncidentResolve(BaseModel):
    resolved: bool = True
    note: Optional[str] = Field(default=None, max_length=2000)


@router.post("/incidents/{incident_id}/resolve", response_model=AgentIncidentOut)
async def resolve_agent_incident(
    incident_id: int,
    data: AgentIncidentResolve,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.admin, UserRole.approver)),
):
    """Mark an agent incident handled (or reopen it). Reviewers only; audited."""
    org_id, user_id = current_user.org_id, current_user.id
    inc = (await db.execute(select(AgentIncident).where(AgentIncident.id == incident_id,
                                                        AgentIncident.org_id == org_id))).scalar_one_or_none()
    if inc is None:
        raise HTTPException(status_code=404, detail="agent_incident.not_found")
    inc.resolved = data.resolved
    await db.commit()
    await AuditService(db).log(org_id, user_id, "agent_incident", incident_id,
                               "resolved" if data.resolved else "reopened",
                               {"incident_type": inc.incident_type, "note": data.note})
    await db.refresh(inc)
    return inc
