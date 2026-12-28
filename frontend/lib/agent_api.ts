// Agent-to-Agent Governance API calls. Reuses the shared axios instance
// and Page<T>/unwrap conventions from api.ts.
import { api, Page } from "./api";
import type {
  Agent,
  AgentCreated,
  DelegationChainT,
  DelegationChainDetail,
  AgentActionT,
  AgentPolicyT,
  AgentIncidentT,
  EscalationSummaryRow,
  KeyRevocationT,
  SigningKeyT,
} from "./agent_types";

function items<T>(p: Page<T>): T[] {
  return p.items;
}

// ---- Agents ----
export async function listAgents(limit?: number) {
  const { data } = await api.get<Page<Agent>>("/agents/", limit ? { params: { limit } } : undefined);
  return items(data);
}

export async function getAgent(id: number) {
  const { data } = await api.get<Agent>(`/agents/${id}`);
  return data;
}

/** The agent's signed Agent Manifest (AgenTrust v0.2), as its COSE file. */
export async function downloadAgentManifest(id: number) {
  const { data } = await api.get(`/agents/${id}/manifest.cose`, { responseType: "blob" });
  const url = window.URL.createObjectURL(new Blob([data], { type: "application/cose" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `agent-${id}-manifest.cose`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(url);
}

export async function registerAgent(payload: {
  name: string;
  description?: string;
  agent_type?: string;
  owner_team?: string;
  capabilities?: string[];
  allowed_tools?: string[];
  allowed_models?: string[];
  max_delegation_depth?: number;
  /** The agent's own Ed25519 public key; the server never generates one. */
  public_key: string;
  /** The agent's own ML-DSA-65 public key (hybrid scheme). */
  pq_public_key?: string;
}) {
  const { data } = await api.post<AgentCreated>("/agents/register", payload);
  return data;
}

export async function updateAgent(
  id: number,
  payload: Partial<{
    name: string;
    description: string;
    owner_team: string;
    capabilities: string[];
    allowed_tools: string[];
    allowed_models: string[];
    max_delegation_depth: number;
    status: string;
  }>
) {
  const { data } = await api.put<Agent>(`/agents/${id}`, payload);
  return data;
}

// ---- Delegation chains ----
export async function listChains() {
  const { data } = await api.get<Page<DelegationChainT>>("/agents/delegation-chains/");
  return items(data);
}

export async function getChain(id: number) {
  const { data } = await api.get<DelegationChainDetail>(`/agents/delegation-chains/${id}`);
  return data;
}

// ---- Actions ----
export async function listAgentActions(params?: { chain_id?: number; agent_id?: number; result?: string }) {
  const { data } = await api.get<Page<AgentActionT>>("/agents/actions/", { params });
  return items(data);
}

/** One page of an agent's actions, newest first, with how many there are. */
export async function pageAgentActions(params: { agent_id: number; result?: string; skip?: number; limit?: number }) {
  return (await api.get<Page<AgentActionT>>("/agents/actions/", { params })).data;
}

export async function approveAgentAction(actionId: number) {
  const { data } = await api.post<AgentActionT>(`/agents/actions/${actionId}/approve`);
  return data;
}

export async function denyAgentAction(actionId: number, reason?: string) {
  const { data } = await api.post<AgentActionT>(`/agents/actions/${actionId}/deny`, { reason });
  return data;
}

// ---- Policies ----
export async function listAgentPolicies() {
  const { data } = await api.get<Page<AgentPolicyT>>("/agents/policies/");
  return items(data);
}

export async function createAgentPolicy(payload: {
  name: string;
  agent_id?: number | null;
  rules: Record<string, unknown>;
  priority?: number;
  enabled?: boolean;
}) {
  const { data } = await api.post<AgentPolicyT>("/agents/policies/", payload);
  return data;
}

// ---- Incidents ----
export async function listAgentIncidents(params?: {
  incident_type?: string;
  severity?: string;
  agent_id?: number;
  unresolved_only?: boolean;
  /** only of the agents in the teams the person administers */
  my_teams?: boolean;
  skip?: number;
  limit?: number;
}) {
  const { data } = await api.get<Page<AgentIncidentT>>("/agents/incidents/", { params });
  return data;
}

export interface AgentIncidentTypeCount {
  incident_type: string | null;
  total: number;
  unresolved: number;
}

/** Every kind of agent incident the organization has, with counts. */
export async function getAgentIncidentTypes() {
  const { data } = await api.get<AgentIncidentTypeCount[]>("/agents/incidents/types");
  return data;
}

export async function resolveAgentIncident(id: number, resolved: boolean, note?: string) {
  const { data } = await api.post<AgentIncidentT>(`/agents/incidents/${id}/resolve`, { resolved, note });
  return data;
}

export async function getEscalationSummary() {
  const { data } = await api.get<{ agents: EscalationSummaryRow[] }>(
    "/agents/incidents/escalation-summary",
  );
  return data;
}

// ---- Governance graph ----
import type { GovernanceGraphT } from "./agent_types";

export async function getGovernanceGraph() {
  const { data } = await api.get<GovernanceGraphT>("/agents/graph");
  return data;
}

// Signature evidence for a signed record (backend api/agents.py::_evidence).
// Verified in the browser by lib/ed25519_verify.ts, offline by tools/provenza_sign.py.
export interface HopVerification {
  format: string;
  record: "delegation_hop" | "agent_action";
  record_id: number;
  hop_id: number | null;
  agent_id: number;
  agent_name: string;
  has_signature: boolean;
  algorithm: "ed25519" | "ed25519+ml-dsa-65" | null;
  signed_payload: Record<string, unknown> | null;
  signed_message: string | null;
  signature: string | null;
  public_key: string | null;
  /** Hybrid signers only: ML-DSA-65 signature and public key over the same bytes. */
  pq_signature: string | null;
  pq_public_key: string | null;
  key_fingerprint: string | null;
  key_origin: "agent" | "server" | null;
  server_verified: boolean;
  /** when the server received the record - what revocation is judged against */
  signed_at?: string | null;
  /** the signing key's entry in the revocation list, if any */
  revocation?: KeyRevocationT | null;
  /** verified AND received before the key stopped being trusted */
  trusted?: boolean;
}

export async function getHopVerification(hopId: number) {
  const { data } = await api.get<HopVerification>(`/agents/delegation-hops/${hopId}/verification`);
  return data;
}

export async function setSigningKey(agentId: number, publicKey: string, pqPublicKey?: string) {
  const { data } = await api.post<Agent>(`/agents/${agentId}/signing-key`, {
    public_key: publicKey,
    pq_public_key: pqPublicKey || null,
  });
  return data;
}

export async function listKeyRevocations(agentId?: number) {
  const { data } = await api.get<KeyRevocationT[]>("/agents/key-revocations", {
    params: agentId != null ? { agent_id: agentId } : undefined,
  });
  return data;
}

export async function revokeSigningKey(agentId: number, keyId: number, reason: string, compromisedSince?: string) {
  const { data } = await api.post<KeyRevocationT>(`/agents/${agentId}/signing-keys/${keyId}/revoke`, {
    reason,
    compromised_since: compromisedSince || null,
  });
  return data;
}

export async function listSigningKeys(agentId: number) {
  const { data } = await api.get<SigningKeyT[]>(`/agents/${agentId}/signing-keys`);
  return data;
}

/** A tool an agent can be given through Provenza's gateways (GET /agents/gateway-tools). */
export interface GatewayTool {
  name: string;
  kind: "mcp" | "http";
  /** approved, its definition unchanged: an agent holding the name sees it */
  usable: boolean;
}

export async function listGatewayTools(): Promise<GatewayTool[]> {
  const { data } = await api.get<{ tools: GatewayTool[] }>("/agents/gateway-tools");
  return data.tools;
}
