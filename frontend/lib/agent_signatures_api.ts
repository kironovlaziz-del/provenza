// Who added an agent, and who answers for it, signed (docs/proof-of-authority.md):
// the server builds the statement, this browser signs it with the session key
// the person's passkey certified, the server checks it.
import { api } from "./api";
import { signWithSessionKey } from "./signing";

export interface AgentSignatureT {
  user_id: number;
  signed_at: string;
  /** as My profile -> Passkeys shows it */
  passkey_fingerprint: string;
  statement_sha256: string;
}

interface Person {
  user_id: number | null;
  name: string | null;
  email: string | null;
  signature: AgentSignatureT | null;
}

export interface AccountabilityT {
  added: Person & { at: string; how: "enrollment" | "direct" };
  owner: Person & { since: string | null };
}

async function sign(base: string): Promise<AgentSignatureT> {
  const { data } = await api.post<{ statement: Record<string, unknown> }>(`${base}/statement`);
  let signature: string;
  try {
    signature = await signWithSessionKey(String(data.statement.session_id), data.statement);
  } catch {
    // the key is not in this browser (cleared storage, another browser)
    throw { response: { data: { detail: "session.no_key" } } };
  }
  return (await api.post<AgentSignatureT>(`${base}/sign`, { statement: data.statement, signature })).data;
}

/** The administrator who issued the token signs what it is for. */
export const signEnrollment = (enrollmentId: number) => sign(`/agent-enrollment/tokens/${enrollmentId}`);

/** The owner signs for an agent that is already there, and the key it has now. */
export const signOwner = (agentId: number) => sign(`/agents/${agentId}/owner`);

export async function getAccountability(agentId: number) {
  return (await api.get<AccountabilityT>(`/agents/${agentId}/accountability`)).data;
}
