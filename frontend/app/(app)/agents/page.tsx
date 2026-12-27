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
      return "pill-critical";
    case "retired":
      return "pill-neutral";
    default:
      return "pill-neutral";
  }
}

export default function AgentsPage() {
  const { t } = useTranslation();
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
  const shown = teamAdmin && mineOnly ? agents.filter((a) => manages(user, a.team_id)) : agents;
  const [mode] = useConsoleMode();
  const simple = mode === "simple";

  function refresh() {
    setLoading(true);
    listAgents()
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

        {!simple && (
          <div style={{ display: "flex", gap: 10, marginBottom: 18, flexWrap: "wrap" }}>
            <Link href="/agent-chains" className="btn btn-sm">{t("agents.view_chains")}</Link>
          </div>
        )}

        {teamAdmin && (
          <label className="u-mb-16" style={{ display: "flex", gap: 8, alignItems: "center", fontWeight: 400 }}>
            <input type="checkbox" style={{ width: "auto" }} checked={mineOnly} onChange={(e) => setMineOnly(e.target.checked)} />
            {t("team_admin.mine_only")}
          </label>
        )}
        {error && <p className="error-text u-mb-16">{error}</p>}
        <div className="panel">
          <div className="panel-header"><h2>{t("agents.table_title")}</h2></div>
          <table>
            <thead>
              <tr>
                <th>{t("agents.col_name")}</th>
                <th>{t("agents.col_type")}</th>
                <th>{t("agents.col_tools")}</th>
                <th>{t("agents.col_depth")}</th>
                <th>{t("agents.col_status")}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {loading && <tr className="empty-row"><td colSpan={6}>{t("common.loading")}</td></tr>}
              {!loading && shown.length === 0 && (
                <tr className="empty-row"><td colSpan={6}>
                  {t("agents.empty")}
                  {(isAdmin || teamAdmin) && <> <Link href="/agents/connect">{t("wizard.first")} →</Link></>}
                </td></tr>
              )}
              {shown.map((a) => (
                <tr key={a.id}>
                  <td>
                    <Link href={`/agents/${a.id}`} style={{ fontWeight: 600 }}>{a.name}</Link>
                    {a.owner_team && (
                      <div className="hint-text" style={{ fontSize: 11 }}>{a.owner_team}</div>
                    )}
                  </td>
                  <td>{a.agent_type || "—"}</td>
                  <td className="mono" style={{ fontSize: 11 }}>
                    {(a.allowed_tools || []).join(", ") || "—"}
                  </td>
                  <td>{a.max_delegation_depth}</td>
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
    </>
  );
}
