"use client";

import React, { Suspense, useEffect, useState } from "react";
import { useParams, useSearchParams } from "next/navigation";
import Link from "next/link";
import { useTranslation } from "react-i18next";
import { ActionsTable, AgentActivity, RESULTS } from "@/components/AgentActions";
import { PageHeader } from "@/components/PageHeader";
import { Tabs, useTab } from "@/components/Tabs";
import { ago } from "@/lib/endpoints_api";
import { manages } from "@/lib/team_admin";
import { stopAgent } from "@/lib/kill_switch_api";
import { downloadAgentManifest, getAgent, updateAgent, listGatewayTools, listKeyRevocations, listSigningKeys, revokeSigningKey, pageAgentActions, setSigningKey, type GatewayTool } from "@/lib/agent_api";
import { ToolNamesHint } from "@/components/ToolNamesHint";
import { splitNames } from "@/lib/tool_names";
import type { Agent, AgentActionT, KeyRevocationT, SigningKeyT } from "@/lib/agent_types";
import { useAuth } from "@/lib/auth";
import { getIdentityOverview } from "@/lib/agent_identity_api";
import { issueEnrollment, type EnrollmentT } from "@/lib/enrollment_api";
import { EnrollmentSignature } from "@/components/EnrollmentSignature";
import { EnrollPanel } from "@/components/EnrollPanel";
import { AgentAccountability } from "@/components/AgentAccountability";
import { AgentAssignment } from "@/components/AgentAssignment";
import { AgentAttestation } from "@/components/AgentAttestation";
import { AgentTask } from "@/components/AgentTask";
import { AgentNetwork } from "@/components/AgentNetwork";
import { ModuleSlot } from "@/modules/slots";
import { translateApiError } from "@/lib/errors";
import { confirmDialog, promptDialog } from "@/components/Dialog";

const TABS = ["overview", "access", "identity", "activity"];
/** How many of its last actions the overview shows. */
const RECENT = 8;

function AgentDetail() {
  const params = useParams<{ id: string }>();
  const agentId = Number(params.id);
  const { t, i18n } = useTranslation();
  const [tab, setTab] = useTab(TABS);
  // /agents/7?tab=activity&result=denied: the list already narrowed
  const asked = useSearchParams().get("result") ?? "";
  const [agent, setAgent] = useState<Agent | null>(null);
  const [actions, setActions] = useState<AgentActionT[]>([]);
  const [loading, setLoading] = useState(true);
  const [keys, setKeys] = useState<SigningKeyT[]>([]);
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  // an administrator of the organization, or of the agent's team
  const managed = manages(user, agent?.team_id);
  const mayStop = managed || user?.role === "approver";
  const [newKey, setNewKey] = useState("");
  const [newPqKey, setNewPqKey] = useState("");
  const [keyError, setKeyError] = useState<string | null>(null);
  const [savingKey, setSavingKey] = useState(false);
  const [revocations, setRevocations] = useState<KeyRevocationT[]>([]);
  const [revoking, setRevoking] = useState<{ keyId: number; reason: string; since: string } | null>(null);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [rekey, setRekey] = useState<EnrollmentT | null>(null);
  const [directAllowed, setDirectAllowed] = useState(false);
  const [statusError, setStatusError] = useState<string | null>(null);
  // "Allowed tools": edited in place by an admin (not when a role sets the rights)
  const [gatewayTools, setGatewayTools] = useState<GatewayTool[] | null>(null);
  const [toolsDraft, setToolsDraft] = useState<string | null>(null);
  const [toolsSaving, setToolsSaving] = useState(false);
  useEffect(() => {
    if (managed) listGatewayTools().then(setGatewayTools).catch(() => undefined);
  }, [managed]);

  useEffect(() => {
    if (!isAdmin) return;
    getIdentityOverview().then((o) => setDirectAllowed(!!o.settings.allow_direct_registration)).catch(() => setDirectAllowed(false));
  }, [isAdmin]);

  // a change answers with the agent alone; its owner and activity stay as read
  const keepAgent = (next: Agent) => setAgent((a) => ({ ...a, ...next }));

  async function reloadKeys() {
    const [ks, rs] = await Promise.all([listSigningKeys(agentId).catch(() => []), listKeyRevocations(agentId).catch(() => [])]);
    setKeys(ks);
    setRevocations(rs);
  }

  async function handleRevoke(e: React.FormEvent) {
    e.preventDefault();
    if (!revoking) return;
    setRevokeError(null);
    try {
      // datetime-local is local time; the API takes an absolute moment
      const since = revoking.since ? new Date(revoking.since).toISOString() : undefined;
      await revokeSigningKey(agentId, revoking.keyId, revoking.reason.trim(), since);
      setRevoking(null);
      setAgent(await getAgent(agentId));
      await reloadKeys();
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
      setRevokeError(translateApiError(detail, t, t("agents.revoke_failed")));
    }
  }

  useEffect(() => {
    Promise.all([getAgent(agentId), pageAgentActions({ agent_id: agentId, limit: RECENT }), listSigningKeys(agentId).catch(() => [])])
      .then(([a, acts, ks]) => {
        setAgent(a);
        setActions(acts.items);
        setKeys(ks);
        listKeyRevocations(agentId).then(setRevocations).catch(() => setRevocations([]));
      })
      .finally(() => setLoading(false));
  }, [agentId]);

  async function handleSetKey(e: React.FormEvent) {
    e.preventDefault();
    setSavingKey(true);
    setKeyError(null);
    try {
      const updated = await setSigningKey(agentId, newKey.trim(), newPqKey.replace(/\s+/g, "") || undefined);
      keepAgent(updated);
      await reloadKeys();
      setNewKey("");
      setNewPqKey("");
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
      setKeyError(
        Array.isArray(detail) && detail[0]?.msg
          ? String(detail[0].msg).replace(/^Value error, /, "")
          : translateApiError(detail, t, t("agents.key_set_failed")),
      );
    } finally {
      setSavingKey(false);
    }
  }

  if (loading) return <div className="content"><p className="hint-text">{t("common.loading")}</p></div>;
  if (!agent) return <div className="content"><p className="hint-text">{t("agents.not_found")}</p></div>;
  const currentKey = keys.find((k) => !k.retired_at) ?? null;
  const revocationOf = (k: SigningKeyT) =>
    revocations.find((r) => r.signing_key_id === k.id || r.fingerprint === k.fingerprint) ?? null;
  const currentRevoked = currentKey ? revocationOf(currentKey) : null;
  const fmt = (iso: string) => new Date(iso).toLocaleString(i18n.language);
  const statusPill = agent.status === "active" ? "pill-low" : agent.status === "suspended" ? "pill-medium"
    : agent.status === "quarantined" ? "pill-high" : "pill-neutral";
  const scheme = !agent.public_key ? "none" : agent.pq_public_key ? "hybrid" : "classic";

  async function kill() {
    const reason = await promptDialog(t("agents.kill_prompt", { name: agent?.name }) as string);
    if (reason === null) return;
    setStatusError(null);
    try {
      await stopAgent(agentId, reason, isAdmin);
      setAgent(await getAgent(agentId));
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
      setStatusError(translateApiError(detail, t, t("agents.status_change_failed")));
    }
  }

  async function changeStatus(next: "active" | "retired") {
    const question = next === "retired" ? t("agents.confirm_retire", { name: agent?.name }) : t("agents.confirm_reactivate", { name: agent?.name });
    if (!await confirmDialog(question)) return;
    setStatusError(null);
    try {
      keepAgent(await updateAgent(agentId, { status: next }));
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
      setStatusError(translateApiError(detail, t, t("agents.status_change_failed")));
    }
  }

  async function saveTools() {
    if (toolsDraft === null) return;
    setToolsSaving(true);
    setStatusError(null);
    try {
      keepAgent(await updateAgent(agentId, { allowed_tools: splitNames(toolsDraft) }));
      setToolsDraft(null);
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
      setStatusError(translateApiError(detail, t, t("agents.tools_save_failed")));
    } finally {
      setToolsSaving(false);
    }
  }
  const toolsEditable = managed && !agent.role_id && agent.status !== "retired";

  const chips = (label: string, values?: string[] | null) => (
    <div className="ag-rights-row">
      <div className="ag-label">{label}</div>
      <div className="ag-chips">
        {values && values.length > 0
          ? values.map((v) => <span key={v} className="pill pill-neutral">{v}</span>)
          : <span className="hint-text">—</span>}
      </div>
    </div>
  );

  return (
    <>
      <PageHeader
        title={agent.name}
        parent={{ href: "/agents", label: t("agents.title") }}
        actions={
          <>
            {(user?.role !== "user" || managed) && (
              <button type="button" className="btn btn-sm" title={t("agents.manifest_hint")} onClick={() => {
                setStatusError(null);
                downloadAgentManifest(agentId).catch(() => setStatusError(t("agents.manifest_failed")));
              }}>
                {t("agents.manifest")}
              </button>
            )}
            {/* active: Kill (suspend) or Retire; suspended: Reactivate or Retire; retired: final */}
            {managed && agent.status !== "retired" && (
              <button type="button" className="btn btn-sm" onClick={() => changeStatus("retired")}>{t("agents.retire")}</button>
            )}
            {managed && agent.status === "suspended" && (
              <button type="button" className="btn btn-sm" onClick={() => changeStatus("active")}>{t("agents.reactivate")}</button>
            )}
            {mayStop && agent.status === "active" && (
              <button type="button" className="btn btn-sm btn-danger" onClick={kill}>{t("agents.kill")}</button>
            )}
          </>
        }
      />
      <div className="content agent-page">
        {/* ---- summary ---- */}
        <div className="panel ag-hero">
          <div className="ag-hero-main">
            <div className="ag-hero-badges">
              <span className={`pill ${statusPill}`}>{t(`agents.status_${agent.status}`, agent.status)}</span>
              {agent.agent_type && <span className="pill pill-neutral">{agent.agent_type}</span>}
              <span className={`pill ${scheme === "hybrid" ? "pill-accent" : scheme === "classic" ? "pill-neutral" : "pill-high"}`}>
                {scheme === "hybrid" ? t("agents.scheme_hybrid_short") : scheme === "classic" ? t("agents.scheme_classic_short") : t("agents.no_key")}
              </span>
              {currentRevoked && <span className="pill pill-critical">{t("agents.key_revoked")}</span>}
              <span className="hint-text">#{agent.id}</span>
            </div>
            {agent.description && <p className="ag-desc">{agent.description}</p>}
          </div>
          <dl className="ag-facts">
            <div><dt>{t("agents.col_owner")}</dt><dd>{agent.owner_name ?? "—"}</dd></div>
            <div><dt>{t("agents.col_team")}</dt><dd>{agent.owner_team ?? "—"}</dd></div>
            <div><dt>{t("agents.created")}</dt><dd>{new Date(agent.created_at).toLocaleDateString(i18n.language)}</dd></div>
          </dl>
        </div>

        {statusError && <p className="error-text ag-banner">{statusError}</p>}
        {agent.status === "retired" && <p className="hint-text ag-banner">{t("agents.retired_note")}</p>}
        {/* a quarantine is released where it was decided: the Behavior Monitor, with the reason and a passkey */}
        {agent.status === "quarantined" && (
          <p className="hint-text ag-banner">
            {t("agents.quarantined_note")}{" "}
            <Link href="/agent-behavior">{t("agents.quarantine_release_link")}</Link>
          </p>
        )}
        {currentRevoked && agent.status === "active" && (
          <p className="error-text ag-banner">{t("agents.current_key_revoked_banner")}</p>
        )}

        <Tabs current={tab} onChange={setTab} tabs={TABS.map((key) => ({ key, label: t(`agents.tab_${key}`) }))} />

        {tab === "overview" && (<>
        <div className="stat-grid">
          <div className="stat">
            <div className="stat-label">{t("agents.col_last")}</div>
            <div className="stat-value">{agent.last_active_at ? ago(agent.last_active_at, i18n.language) : t("agents.never")}</div>
          </div>
          <div className="stat">
            <div className="stat-label">{t("agents.stat_actions")}</div>
            <div className="stat-value">{agent.actions_7d ?? 0}</div>
          </div>
          <div className="stat">
            <div className="stat-label">{t("agents.stat_denied")}</div>
            <div className="stat-value">
              {agent.denied_7d ? <Link className="stat-bad" href={`/agents/${agentId}?tab=activity&result=denied`}>{agent.denied_7d}</Link> : 0}
            </div>
          </div>
          <div className="stat">
            <div className="stat-label">{t("agents.stat_waiting")}</div>
            <div className="stat-value">
              {agent.waiting ? <Link className="stat-wait" href={mayStop ? "/approvals" : `/agents/${agentId}?tab=activity&result=pending_approval`}>{agent.waiting}</Link> : 0}
            </div>
          </div>
        </div>

        <section className="panel ag-section">
          <div className="panel-header">
            <h2>{t("agents.recent_actions")}</h2>
            {actions.length > 0 && <button type="button" className="link-button" onClick={() => setTab("activity")}>{t("agents.all_activity")} →</button>}
          </div>
          <ActionsTable actions={actions} empty={t("chains.no_actions")} />
        </section>

        <div className="ag-grid">
          {/* ---- the task a person gave ---- */}
          <AgentTask agentId={agentId} active={agent.status === "active"} teamId={agent.team_id} />

          {/* ---- who added it, and who answers for it ---- */}
          <AgentAccountability agentId={agentId} teamId={agent.team_id} keyFingerprint={agent.key_fingerprint} retired={agent.status === "retired"} />
        </div>
        </>)}

        {tab === "access" && (<>
          {/* ---- access ---- */}
          <section className="panel ag-section">
            <div className="panel-header"><h2>{t("agents.access")}</h2></div>
            <div className="panel-body ag-stack">
              <AgentAssignment agent={agent} editable={managed} onChanged={() => { getAgent(agentId).then(setAgent).catch(() => undefined); }} />
              {chips(t("agents.capabilities"), agent.capabilities)}
              {toolsDraft === null ? (
                <>
                  {chips(t("agents.tools"), agent.allowed_tools)}
                  {managed && <ToolNamesHint names={agent.allowed_tools ?? []} known={gatewayTools} />}
                  {toolsEditable && (
                    <button type="button" className="btn btn-sm ag-edit-tools"
                      onClick={() => setToolsDraft((agent.allowed_tools ?? []).join(", "))}>
                      {t("agents.tools_edit")}
                    </button>
                  )}
                </>
              ) : (
                <div className="ag-rights-row">
                  <label className="ag-label" htmlFor="ag-tools">{t("agents.tools")}</label>
                  <div className="ag-tools-edit">
                    <input id="ag-tools" value={toolsDraft} onChange={(e) => setToolsDraft(e.target.value)}
                      placeholder="deepwiki.read_wiki_structure, deepwiki.ask_wiki_question" autoFocus />
                    <p className="hint-text">{t("agents.comma_hint")}</p>
                    <ToolNamesHint names={splitNames(toolsDraft)} known={gatewayTools} />
                    <div className="ag-tools-actions">
                      <button type="button" className="btn btn-sm btn-primary" disabled={toolsSaving} onClick={saveTools}>{t("common.save")}</button>
                      <button type="button" className="btn btn-sm" disabled={toolsSaving} onClick={() => setToolsDraft(null)}>{t("common.cancel")}</button>
                    </div>
                  </div>
                </div>
              )}
              {chips(t("agents.models"), agent.allowed_models)}
              <div>
                <div className="ag-label">{t("agents.max_depth")}</div>
                {agent.max_delegation_depth}
              </div>
              {(user?.role === "admin" || user?.role === "approver") && (
                <Link href={`/policy-hierarchy?agent=${agent.id}`} className="ag-small">{t("ph.agent_effective_link")} →</Link>
              )}
            </div>
          </section>

        {/* ---- its own network (administrators: egress workloads are theirs) ---- */}
        {isAdmin && <AgentNetwork agentId={agentId} />}

        <ModuleSlot name="agent" agentId={agentId} />
        </>)}

        {tab === "identity" && (<>
          {/* ---- identity ---- */}
          <section className="panel ag-section">
            <div className="panel-header"><h2>{t("agents.identity")}</h2></div>
            <div className="panel-body ag-stack">
              <AgentAttestation agentId={agentId} rev={agent.role_id} />
              {agent.key_fingerprint ? (
                <>
                  <div>
                    <div className="ag-label">{t("agents.key_fingerprint")}</div>
                    <code className="ag-code">{agent.key_fingerprint}</code>
                  </div>
                  <div className="ag-kv">
                    <div><div className="ag-label">{t("agents.scheme")}</div>{agent.pq_public_key ? t("agents.scheme_hybrid") : t("agents.scheme_classic")}</div>
                    {agent.key_origin && <div><div className="ag-label">{t("agents.key_origin")}</div>{t(`agents.key_origin_${agent.key_origin}`)}</div>}
                    {currentKey && <div><div className="ag-label">{t("agents.key_from")}</div>{fmt(currentKey.created_at)}</div>}
                  </div>
                  {currentRevoked && (
                    <div className="ag-revoked">
                      <span className="pill pill-critical">{t("agents.key_revoked")}</span>{" "}
                      {t("agents.key_untrusted_from", { time: fmt(currentRevoked.untrusted_from) })}
                      {currentRevoked.reason && <div className="hint-text">{currentRevoked.reason}</div>}
                    </div>
                  )}
                  <p className="hint-text ag-small">
                    {agent.key_origin === "server" ? t("agents.key_server_note") : t("agents.key_agent_note")}
                  </p>
                  {agent.public_key && (
                    <details className="ag-details">
                      <summary>{t("agents.public_key")}</summary>
                      <code className="ag-code">{agent.public_key}</code>
                      {agent.pq_public_key && (
                        <>
                          <div className="ag-label" style={{ marginTop: 8 }}>{t("agents.pq_public_key")}</div>
                          <code className="ag-code ag-code-long">{agent.pq_public_key}</code>
                        </>
                      )}
                    </details>
                  )}
                </>
              ) : (
                <p className="hint-text">{t("agents.no_key_hint")}</p>
              )}
            </div>
          </section>

        {/* ---- signing keys ---- */}
        <section className="panel ag-section">
          <div className="panel-header"><h2>{t("agents.signing_keys")}</h2></div>
          <div className="ag-table-wrap">
            <table className="table-cards">
              <thead>
                <tr>
                  <th>{t("agents.key_fingerprint")}</th>
                  <th>{t("agents.scheme")}</th>
                  <th>{t("agents.key_origin")}</th>
                  <th>{t("agents.key_period")}</th>
                  <th>{t("agents.key_revocation")}</th>
                </tr>
              </thead>
              <tbody>
                {keys.length === 0 && <tr className="empty-row"><td colSpan={5}>—</td></tr>}
                {keys.map((k) => {
                  const rev = revocationOf(k);
                  return (
                    <React.Fragment key={k.id}>
                      <tr>
                        <td data-label={t("agents.key_fingerprint")}>
                          <code className="ag-fp" title={k.fingerprint}>{k.fingerprint}</code>
                        </td>
                        <td data-label={t("agents.scheme")}>
                          <span className={`pill ${k.pq_public_key ? "pill-accent" : "pill-neutral"}`}>
                            {k.pq_public_key ? t("agents.scheme_hybrid_short") : t("agents.scheme_classic_short")}
                          </span>
                        </td>
                        <td data-label={t("agents.key_origin")} className="ag-nowrap">{t(`agents.key_origin_${k.origin}`)}</td>
                        <td data-label={t("agents.key_period")} className="ag-period">
                          <div>{fmt(k.created_at)}</div>
                          <div className="hint-text">→ {k.retired_at ? fmt(k.retired_at) : t("agents.key_current")}</div>
                        </td>
                        <td data-label={t("agents.key_revocation")}>
                          {rev ? (
                            <div className="ag-rev-cell" title={rev.reason}>
                              <span className="pill pill-critical">{t("agents.key_revoked")}</span>
                              <div className="hint-text">{t("agents.key_untrusted_from", { time: fmt(rev.untrusted_from) })}</div>
                              {rev.reason && <div className="hint-text ag-reason">«{rev.reason}»</div>}
                            </div>
                          ) : managed ? (
                            <button type="button" className="btn btn-sm" onClick={() => { setRevokeError(null); setRevoking({ keyId: k.id, reason: "", since: "" }); }}>
                              {t("agents.key_revoke")}
                            </button>
                          ) : <span className="hint-text">—</span>}
                        </td>
                      </tr>
                      {revoking?.keyId === k.id && (
                        <tr className="ag-form-row">
                          <td colSpan={5}>
                            <form onSubmit={handleRevoke} className="ag-stack">
                              <div className="hint-text">{t(k.retired_at ? "agents.revoke_hint" : "agents.revoke_hint_current")}</div>
                              <div className="form-row">
                                <div className="field">
                                  <label htmlFor={`rv-reason-${k.id}`}>{t("agents.revoke_reason")}</label>
                                  <input id={`rv-reason-${k.id}`} required minLength={3} maxLength={500} value={revoking.reason}
                                    onChange={(e) => setRevoking({ ...revoking, reason: e.target.value })} />
                                </div>
                                <div className="field">
                                  <label htmlFor={`rv-since-${k.id}`}>{t("agents.revoke_since")}</label>
                                  <input id={`rv-since-${k.id}`} type="datetime-local" value={revoking.since}
                                    onChange={(e) => setRevoking({ ...revoking, since: e.target.value })} />
                                </div>
                              </div>
                              {revokeError && <div className="error-text">{revokeError}</div>}
                              <div className="ag-actions">
                                <button type="submit" className="btn btn-sm btn-danger">{t("agents.key_revoke")}</button>
                                <button type="button" className="btn btn-sm" onClick={() => setRevoking(null)}>{t("common.cancel")}</button>
                              </div>
                            </form>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
          {managed && (
            <div className="panel-body ag-footer">
              <div className="hint-text ag-small">{t("enroll.rotate_hint")}</div>
              {!rekey ? (
                <div>
                  <button type="button" className="btn btn-sm" onClick={async () => {
                    try {
                      setRekey(await issueEnrollment({ purpose: "rekey", agent_id: agentId, require_hybrid: !!agent?.pq_public_key }));
                    } catch (err) {
                      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
                      setKeyError(translateApiError(detail, t, t("agents.key_set_failed")));
                    }
                  }}>
                    {t("enroll.issue_rekey")}
                  </button>
                  {keyError && !directAllowed && <p className="error-text">{keyError}</p>}
                </div>
              ) : (
                <>
                  <p className="hint-text">{t("enroll.token_once")}</p>
                  <EnrollmentSignature issued={rekey} />
                  <EnrollPanel token={rekey.token ?? ""} hybrid={rekey.require_hybrid} rekey enrollmentId={rekey.id} />
                </>
              )}
            </div>
          )}
          {isAdmin && directAllowed && (
            <details className="panel-body ag-footer ag-details">
              <summary>{t("agents.key_replace")} — {t("enroll.unproven")}</summary>
              <form onSubmit={handleSetKey} style={{ marginTop: 10 }}>
                <div className="field">
                  <label htmlFor="ag-new-key">{t("agents.public_key")}</label>
                  <input id="ag-new-key" className="mono" required value={newKey} onChange={(e) => setNewKey(e.target.value)}
                    placeholder={t("agents.public_key_placeholder")} />
                  <p className="hint-text">{t("agents.key_replace_hint")}</p>
                </div>
                <div className="field">
                  <label htmlFor="ag-new-pq">{t("agents.pq_public_key")}</label>
                  <textarea id="ag-new-pq" className="mono" rows={3} value={newPqKey} onChange={(e) => setNewPqKey(e.target.value)}
                    placeholder={t("agents.pq_public_key_placeholder")} style={{ fontSize: 12, wordBreak: "break-all" }} />
                  <p className="hint-text">{t("agents.pq_public_key_replace_hint")}</p>
                </div>
                {keyError && <p className="error-text">{keyError}</p>}
                <button className="btn btn-sm btn-primary" type="submit" disabled={savingKey || !newKey.trim()}>
                  {t("agents.key_replace_submit")}
                </button>
              </form>
            </details>
          )}
        </section>
        </>)}

        {tab === "activity" && (
          <AgentActivity key={asked} agentId={agentId} initial={(RESULTS as readonly string[]).includes(asked) ? asked : ""} />
        )}
      </div>
    </>
  );
}

export default function AgentDetailPage() {
  return (
    <Suspense>
      <AgentDetail />
    </Suspense>
  );
}
