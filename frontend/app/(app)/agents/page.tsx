"use client";

// The organization's agents. Admins connect one with Connect an agent (two
// steps, /agents/connect); the full console also offers the full registration
// form and the delegation chains.

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { useTranslation } from "react-i18next";
import { PageHeader } from "@/components/PageHeader";
import { LoadError } from "@/components/LoadError";
import { apiErrorMessage } from "@/lib/inventory_api";
import { listAgents, updateAgent } from "@/lib/agent_api";
import { ago } from "@/lib/endpoints_api";
import { isTeamAdmin, manages } from "@/lib/team_admin";
import { stopAgent } from "@/lib/kill_switch_api";
import { useAuth } from "@/lib/auth";
import { useConsoleMode } from "@/lib/console_mode";
import { translateApiError } from "@/lib/errors";
import type { Agent } from "@/lib/agent_types";
import { confirmDialog, promptDialog } from "@/components/Dialog";

function statusClass(s: string): string {
  switch (s) {
    case "active":
      return "pill-low";
    case "suspended":
      return "pill-medium";
    case "quarantined":
      return "pill-high";
    default:
      return "pill-neutral";
  }
}

const STATUSES = ["active", "suspended", "quarantined", "retired"] as const;

/** The first tools an agent may use, and how many more there are. */
function Tools({ names }: { names: string[] }) {
  if (names.length === 0) return <>—</>;
  const rest = names.slice(3);
  return (
    <span className="tool-list">
      {names.slice(0, 3).map((n) => <code key={n}>{n}</code>)}
      {rest.length > 0 && <span className="hint-text" title={rest.join(", ")}>+{rest.length}</span>}
    </span>
  );
}

export default function AgentsPage() {
  const { t, i18n } = useTranslation();
  const [agents, setAgents] = useState<Agent[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const teamAdmin = !isAdmin && isTeamAdmin(user);
  // who administers teams starts with the agents of those
  const [mineOnly, setMineOnly] = useState(true);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("");
  const mine = teamAdmin && mineOnly ? agents.filter((a) => manages(user, a.team_id)) : agents;
  const q = query.trim().toLowerCase();
  const shown = mine.filter((a) => (!status || a.status === status)
    && (!q || [a.name, a.owner_name, a.owner_team, a.agent_type, ...(a.allowed_tools ?? [])].some((v) => v?.toLowerCase().includes(q))));
  const [mode] = useConsoleMode();
  const simple = mode === "simple";

  function refresh() {
    setLoading(true);
    listAgents(500)
      .then((v) => { setAgents(v); setLoadError(null); })
      .catch((e) => setLoadError(apiErrorMessage(e, t("common.load_failed"))))
      .finally(() => setLoading(false));
  }

  // eslint-disable-next-line react-hooks/exhaustive-deps -- loads once, when the page opens
  useEffect(refresh, []);

  async function handleKill(a: Agent) {
    const reason = await promptDialog(t("agents.kill_prompt", { name: a.name }) as string);
    if (reason === null) return; // cancelled
    setBusyId(a.id);
    setError(null);
    try {
      await stopAgent(a.id, reason, isAdmin);
      refresh();
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
      setError(translateApiError(detail, t, t("agents.status_change_failed")));
    } finally {
      setBusyId(null);
    }
  }

  async function handleReactivate(a: Agent) {
    if (!await confirmDialog(t("agents.confirm_reactivate", { name: a.name }))) return;
    setBusyId(a.id);
    setError(null);
    try {
      await updateAgent(a.id, { status: "active" });
      refresh();
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
      setError(translateApiError(detail, t, t("agents.status_change_failed")));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <PageHeader
        title={t("agents.title")}
        actions={isAdmin || teamAdmin ? (
          <>
            {isAdmin && !simple && <Link href="/agents/new" className="btn btn-sm">{t("agents.register")}</Link>}
            <Link href="/agents/connect" className="btn btn-primary btn-sm">{t("wizard.title")}</Link>
          </>
        ) : undefined}
      />
      <div className="content">
          <LoadError message={loadError} onRetry={refresh} />
        <p className="hint-text u-mb-16">{t("agents.hint")}</p>

        {teamAdmin && (
          <label className="u-mb-16" style={{ display: "flex", gap: 8, alignItems: "center", fontWeight: 400 }}>
            <input type="checkbox" style={{ width: "auto" }} checked={mineOnly} onChange={(e) => setMineOnly(e.target.checked)} />
            {t("team_admin.mine_only")}
          </label>
        )}
        {error && <p className="error-text u-mb-16">{error}</p>}
        <div className="panel">
          <div className="panel-header panel-tools">
            <h2>{t("agents.table_title")} <span className="tab-badge">{mine.length}</span></h2>
            <div className="u-row-tight">
              <input type="search" aria-label={t("agents.search")} placeholder={t("agents.search")} value={query} onChange={(e) => setQuery(e.target.value)} />
              <select aria-label={t("agents.col_status")} value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">{t("agents.status_all")}</option>
                {STATUSES.map((v) => <option key={v} value={v}>{t(`agents.status_${v}`)}</option>)}
              </select>
              {!simple && <Link href="/agent-chains" className="btn btn-sm">{t("agents.view_chains")}</Link>}
            </div>
          </div>
          <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>{t("agents.col_name")}</th>
                <th>{t("agents.col_owner")}</th>
                <th>{t("agents.col_team")}</th>
                <th>{t("agents.col_tools")}</th>
                <th>{t("agents.col_last")}</th>
                <th>{t("agents.stat_denied")}</th>
                <th>{t("agents.col_status")}</th>
                <th><span className="sr-only">{t("agents.col_actions")}</span></th>
              </tr>
            </thead>
            <tbody>
              {loading && <tr className="empty-row"><td colSpan={8}>{t("common.loading")}</td></tr>}
              {!loading && shown.length === 0 && (
                <tr className="empty-row"><td colSpan={8}>
                  {mine.length > 0 ? t("agents.no_match") : <>
                    {t("agents.empty")}
                    {(isAdmin || teamAdmin) && <> <Link href="/agents/connect">{t("wizard.first")} →</Link></>}
                  </>}
                </td></tr>
              )}
              {shown.map((a) => (
                <tr key={a.id}>
                  <td>
                    <Link href={`/agents/${a.id}`} style={{ fontWeight: 600 }}>{a.name}</Link>
                    {(a.description || a.agent_type) && <div className="hint-text clamp-1" title={a.description ?? undefined}>{a.description || a.agent_type}</div>}
                  </td>
                  <td>{a.owner_name ?? "—"}</td>
                  <td>{a.owner_team ?? "—"}</td>
                  <td><Tools names={a.allowed_tools ?? []} /></td>
                  <td className="u-nowrap" title={a.last_active_at ? new Date(a.last_active_at).toLocaleString(i18n.language) : undefined}>
                    {a.last_active_at ? ago(a.last_active_at, i18n.language) : <span className="hint-text">{t("agents.never")}</span>}
                  </td>
                  <td>
                    {a.denied_7d ? <Link className="stat-bad" href={`/agents/${a.id}?tab=activity&result=denied`}>{a.denied_7d}</Link> : "0"}
                    {!!a.waiting && <div className="hint-text">{t("agents.waiting_n", { count: a.waiting })}</div>}
                  </td>
                  <td>
                    <span className={`pill ${statusClass(a.status)}`}>
                      {t(`agents.status_${a.status}`, a.status)}
                    </span>
                  </td>
                  <td className="u-nowrap" style={{ textAlign: "right" }}>
                    {/* active: stop it now; suspended: switch it back on; retired: final, nothing to do */}
                    {(manages(user, a.team_id) || user?.role === "approver") && a.status === "active" && (
                      <button className="btn btn-sm btn-danger" disabled={busyId === a.id} onClick={() => handleKill(a)}>
                        {t("agents.kill")}
                      </button>
                    )}
                    {manages(user, a.team_id) && a.status === "suspended" && (
                      <button className="btn btn-sm" disabled={busyId === a.id} onClick={() => handleReactivate(a)}>
                        {t("agents.reactivate")}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </div>
      </div>
    </>
  );
}
