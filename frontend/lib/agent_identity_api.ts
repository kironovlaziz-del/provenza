// Agent identity API (X-Agent-Key lifecycle). Reuses the shared axios instance from api.ts.
import { api } from "./api";
import { apiErrorText } from "./errors";

export interface IdentitySettings {
  require_agent_key: boolean;
  rotation_grace_minutes: number;
  /** Every agent must sign with Ed25519 + ML-DSA-65 (post-quantum hybrid). */
  require_pq_signatures: boolean;
  /** Direct registration and admin key replacement without proof of possession. Off by default. */
  allow_direct_registration?: boolean;
  /** Act only from a host whose latest egress check found it confined to the egress proxy. */
  require_confined_egress?: boolean;
  egress_check_max_age_hours?: number;
  /** Every call must name a task a person gave the agent, signed (docs/proof-of-authority.md). */
  require_task_mandate?: boolean;
  /** An enrollment token works only once the administrator who issued it signed it. */
  require_signed_enrollment?: boolean;
  /** Every agent attests under this policy unless its role has one; 0 clears it when saving. */
  default_attestation_policy_id?: number | null;
  source?: "default" | "org";
}

export interface AgentKeyRow {
  agent_id: number;
  name: string;
  status: string;
  owner_user_id: number | null;
  owner: string | null;
  owner_active: boolean;
  /** the owner signed for the agent with their passkey */
  owner_signed_at?: string | null;
  has_public_key: boolean;
  key_last_used_at: string | null;
  key_rotated_at: string | null;
  key_revoked_at: string | null;
  previous_key_valid_until: string | null;
}

export interface IdentityOverview {
  settings: IdentitySettings;
  agents: AgentKeyRow[];
}

export async function getIdentityOverview() {
  const { data } = await api.get<IdentityOverview>("/agent-identity/");
  return data;
}

export async function saveIdentitySettings(s: IdentitySettings) {
  const { data } = await api.put("/agent-identity/settings", {
    require_agent_key: s.require_agent_key,
    rotation_grace_minutes: s.rotation_grace_minutes,
    require_pq_signatures: s.require_pq_signatures,
    allow_direct_registration: s.allow_direct_registration,
    require_confined_egress: s.require_confined_egress,
    egress_check_max_age_hours: s.egress_check_max_age_hours,
    require_task_mandate: s.require_task_mandate,
    require_signed_enrollment: s.require_signed_enrollment,
    default_attestation_policy_id: s.default_attestation_policy_id,
  });
  return data;
}

export async function rotateKey(agentId: number) {
  const { data } = await api.post<{ agent_id: number; api_key: string; previous_key_valid_until: string | null }>(
    `/agent-identity/agents/${agentId}/rotate`,
  );
  return data;
}

/** The person accountable for the agent: an active administrator. An agent
 *  without one is stopped and its key revoked; this does not switch it back on. */
export async function changeOwner(agentId: number, ownerUserId: number) {
  const { data } = await api.put(`/agents/${agentId}/owner`, { owner_user_id: ownerUserId });
  return data;
}

export async function revokeKey(agentId: number) {
  const { data } = await api.post(`/agent-identity/agents/${agentId}/revoke`);
  return data;
}

export function identityError(err: unknown, fallback: string): string {
  return apiErrorText(err, fallback);
}

export interface EgressCheckT {
  check_id: number;
  agent_id: number;
  verdict: "pending" | "confined" | "open";
  targets: string[];
  reported_at: string | null;
  beacon_hit_at: string | null;
  results: { target: string; reachable: boolean }[] | null;
}

/** Each agent's latest egress check (app/services/egress_check.py). */
export async function listEgressChecks() {
  const { data } = await api.get<{ checks: EgressCheckT[] }>("/agent-identity/egress");
  return data.checks;
}

export type LockdownKind = "kubernetes" | "docker" | "nftables";
export interface LockdownT {
  kind: LockdownKind;
  files: { name: string; content: string }[];
  agent_env: Record<string, string>;
  notes: string[];
  verify: string;
}

export async function renderLockdown(params: Record<string, unknown>) {
  const { data } = await api.post<LockdownT>("/egress-lockdown/render", params);
  return data;
}
