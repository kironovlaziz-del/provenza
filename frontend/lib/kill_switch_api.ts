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
  /** the signed stop, like lift_proof; none for a stop made without a signature */
  engage_proof?: Record<string, unknown> | null;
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

export interface StopInput {
  scope: KillScope;
  target_id?: number | null;
  reason: string;
  confirm?: string;
  terminate_chains?: boolean;
}

/** How long an administrator's stop waits for its signature. */
export const SIGN_WAIT_MS = 3000;

async function signedStop(input: StopInput) {
  const { data } = await api.post<{ statement: Record<string, unknown> }>("/kill-switch/events/statement", input);
  return { statement: data.statement, signature: await signStatement(data.statement) };
}

const statusOf = (err: unknown) => (err as { response?: { status?: number } })?.response?.status;

/** Stop. An approver's stop is signed with this session's key. So is an
 *  administrator's when the key is there; when signing fails or takes long,
 *  theirs goes ahead without it - a stop must not wait for a key. */
export async function stopScope(input: StopInput, mayGoUnsigned: boolean) {
  const send = async (signed: object) => (await api.post<KillEventT>("/kill-switch/events", { ...input, ...signed })).data;
  if (!mayGoUnsigned) return send(await signedStop(input));
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), SIGN_WAIT_MS); });
  const signed = await Promise.race([signedStop(input).catch(() => null), late]);
  clearTimeout(timer);
  if (!signed) return send({});
  try {
    return await send(signed);
  } catch (err) {
    // the server did not take the signature (nothing was stopped): without it
    if (statusOf(err) === 403 || statusOf(err) === 422) return send({});
    throw err;
  }
}

/** The Kill button on the agent pages: one agent, with its delegation chains. */
export function stopAgent(id: number, reason: string, mayGoUnsigned: boolean) {
  const given = reason.trim();
  return stopScope({
    scope: "agent", target_id: id, terminate_chains: true,
    reason: given.length >= 3 ? given : given ? `Agent stopped (${given})` : "Agent stopped (no reason given)",
  }, mayGoUnsigned);
}

/** Another way to lift a stop, from a module's part of the form (modules/slots.tsx). */
export interface LiftWayT {
  /** what the part asks for is filled in */
  ready: boolean;
  /** what the button says instead of "Lift this stop" */
  label?: string;
  /** the lifted stop, or a notice when it is not lifted yet */
  lift: (id: number, reason?: string) => Promise<KillEventT | { notice: string }>;
}

/** What this session's key signs, signed; the caller sends it back. */
export async function signStatement(statement: Record<string, unknown>) {
  try {
    return await signWithSessionKey(String(statement.session_id), statement);
  } catch {
    // the key is not in this browser (cleared storage, another browser)
    throw { response: { data: { detail: "session.no_key" } } };
  }
}

/** Lifting is signed with this session's key, like a release from quarantine:
 *  the statement names the stop and the reason. */
export async function liftStop(id: number, reason?: string) {
  const base = `/kill-switch/events/${id}/lift`;
  const body = { reason: reason || null };
  const { data: st } = await api.post<{ statement: Record<string, unknown> }>(`${base}/statement`, body);
  const signature = await signStatement(st.statement);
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

// ---------------------------------------------------------------- "is it still stopped?" (stop checks)

export interface StopCheckT {
  id: number;
  stop_id: number;
  nonce: string;
  requested_by: number | null;
  requested_at: string;
  due_at: string;
  /** null until every point answered, or the time is up */
  result: { points: { point: string; point_id: number; result: "answered" | "no_answer" }[] } | null;
  audit_id: number | null;
  points: { point: "egress_sensor" | "egress_proxy"; point_id: number; name: string | null;
    key_fingerprint: string | null; answered: boolean; holds: Record<string, unknown> | null }[];
}

/** A fresh nonce made here, in the browser: the answers must name it, so
 *  they cannot be older than the question. base64url of 24 random bytes. */
export function freshNonce(): string {
  const b = new Uint8Array(24);
  crypto.getRandomValues(b);
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function askStillStopped(id: number, nonce: string) {
  const { data } = await api.post<StopCheckT>(`/kill-switch/events/${id}/checks`, { nonce });
  return data;
}

export async function stopCheck(id: number, checkId: number) {
  const { data } = await api.get<StopCheckT>(`/kill-switch/events/${id}/checks/${checkId}`);
  return data;
}

export async function stopCheckProof(id: number, checkId: number) {
  const { data } = await api.get<Record<string, unknown>>(`/kill-switch/events/${id}/checks/${checkId}/proof`);
  return data;
}
