// Kill switch (backend services/kill_switch.py, /api/v1/kill-switch).
import { api } from "./api";
import { signWithSessionKey } from "./signing";

export type KillScope = "agent" | "team" | "all_agents" | "org_traffic";
export const KILL_SCOPES: KillScope[] = ["agent", "team", "all_agents", "org_traffic"];
export const ORG_WIDE: KillScope[] = ["all_agents", "org_traffic"];

export interface StoppedAgent {
  id: number;
  name: string | null;
  status?: string;
  event_id?: number;
  why?: string;
}

export interface KillEventT {
  id: number;
  scope: KillScope;
  agent_id: number | null;
  team_id: number | null;
  target_name: string | null;
  reason: string;
  active: boolean;
  agents: StoppedAgent[];
  chains: number[];
  team_ids: number[];
  created_at: string;
  created_by: number | null;
  created_by_email: string | null;
  lifted_at: string | null;
  lifted_by: number | null;
  lifted_by_email: string | null;
  lift_reason: string | null;
  lift_result: {
    restored: StoppedAgent[];
    kept: StoppedAgent[];
    skipped: StoppedAgent[];
    chains_not_resumed: number;
    // ended because its agent was retired, not lifted: nothing was given back
    retired?: boolean;
  } | null;
  /** the administrator's signed lift: statement, session signature, certificate, passkey */
  lift_proof: Record<string, unknown> | null;
}

export interface KillOverviewT {
  traffic_stopped: boolean;
  all_agents_stopped: boolean;
  active: KillEventT[];
  agents: Record<string, number>;
}

export async function killOverview() {
  const { data } = await api.get<KillOverviewT>("/kill-switch");
  return data;
}

export async function killEvents(limit = 100) {
  const { data } = await api.get<KillEventT[]>("/kill-switch/events", { params: { limit } });
  return data;
}

export async function stopScope(input: {
  scope: KillScope;
  target_id?: number | null;
  reason: string;
  confirm?: string;
  terminate_chains?: boolean;
}) {
  const { data } = await api.post<KillEventT>("/kill-switch/events", input);
  return data;
}

/** Lifting is signed with this session's key, like a release from quarantine:
 *  the statement names the stop and the reason. Stopping is not signed. */
export async function liftStop(id: number, reason?: string) {
  const base = `/kill-switch/events/${id}/lift`;
  const body = { reason: reason || null };
  const { data: st } = await api.post<{ statement: Record<string, unknown> }>(`${base}/statement`, body);
  let signature: string;
  try {
    signature = await signWithSessionKey(String(st.statement.session_id), st.statement);
  } catch {
    // the key is not in this browser (cleared storage, another browser)
    throw { response: { data: { detail: "session.no_key" } } };
  }
  const { data } = await api.post<KillEventT>(base, { ...body, statement: st.statement, signature });
  return data;
}

// ---------------------------------------------------------------- stop receipts (services/stop_receipt.py)

export type AckStatus = "expected" | "acknowledged" | "late" | "no_key";

export interface StopAckT {
  point: "egress_sensor" | "egress_proxy";
  point_id: number;
  name: string | null;
  status: AckStatus;
  key_fingerprint: string | null;
  received_at: string | null;
  acknowledged_at: number | null;
  holds: Record<string, unknown> | null;
}

export interface StopReceiptT {
  stop_id: number;
  /** null until made: when every point answered, or ack_seconds after the stop */
  receipt: {
    made_at: string;
    ack_seconds: number;
    server: { agents_suspended: number[]; chains_terminated: number[]; approvals_closed: number[];
      approvals_voided: number[] };
    policy_release: { number: number; manifest_sha256: string } | null;
    points: { point: string; point_id: number; result: "acknowledged" | "not_reached" | "no_key" }[];
  } | null;
  audit_id: number | null;
  due_at: string | null;
  acknowledgements: StopAckT[];
}

export async function stopReceipt(id: number) {
  const { data } = await api.get<StopReceiptT>(`/kill-switch/events/${id}/receipt`);
  return data;
}

/** The sealed receipt with its audit proof and the signed release that lists
 *  the points' keys - for tools/provenza_audit.py stop. 409 until a
 *  checkpoint covers the receipt. */
export async function stopProof(id: number) {
  const { data } = await api.get<Record<string, unknown>>(`/kill-switch/events/${id}/proof`);
  return data;
}
