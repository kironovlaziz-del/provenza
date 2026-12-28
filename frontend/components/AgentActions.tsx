"use client";

// What an agent did: every action with its verdict and why, newest first. On
// the agent's page the overview shows the last few, the Activity tab all of
// them, by verdict.

import Link from "next/link";
import React, { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { pageAgentActions } from "@/lib/agent_api";
import type { AgentActionT } from "@/lib/agent_types";
import { errorMessage } from "@/lib/errors";

const PAGE = 50;
export const RESULTS = ["allowed", "denied", "pending_approval"] as const;
const RESULT_CLASS: Record<string, string> = { allowed: "pill-low", denied: "pill-critical", pending_approval: "pill-medium" };

export function ActionsTable({ actions, empty }: { actions: AgentActionT[]; empty: string }) {
  const { t, i18n } = useTranslation();
  return (
    <div className="ag-table-wrap">
      <table className="table-cards">
        <thead>
          <tr>
            <th>{t("evidence.action_id")}</th>
            <th>{t("chains.tl_time")}</th>
            <th>{t("chains.tl_tool")}</th>
            <th>{t("chains.tl_result")}</th>
            <th>{t("chains.tl_reason")}</th>
          </tr>
        </thead>
        <tbody>
          {actions.length === 0 && <tr className="empty-row"><td colSpan={5}>{empty}</td></tr>}
          {actions.map((a) => (
            <tr key={a.id}>
              <td data-label={t("evidence.action_id")} className="mono">
                {/* the action's receipt: what an auditor checks offline */}
                <Link href={`/audit?tab=evidence&action=${a.id}`} title={t("evidence.receipt_title")}>#{a.id}</Link>
              </td>
              <td data-label={t("chains.tl_time")} className="ag-nowrap">{new Date(a.created_at).toLocaleString(i18n.language)}</td>
              <td data-label={t("chains.tl_tool")} className="mono">{a.tool_name}</td>
              <td data-label={t("chains.tl_result")}>
                <span className={`pill ${RESULT_CLASS[a.policy_check_result ?? ""] ?? "pill-neutral"}`}>
                  {t(`agents.result_${a.policy_check_result}`, a.policy_check_result ?? "—")}
                </span>
              </td>
              <td data-label={t("chains.tl_reason")} className="hint-text">{a.reason || "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function AgentActivity({ agentId, initial = "" }: { agentId: number; initial?: string }) {
  const { t } = useTranslation();
  const [result, setResult] = useState(initial);
  const [actions, setActions] = useState<AgentActionT[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (skip: number) => pageAgentActions({ agent_id: agentId, result: result || undefined, skip, limit: PAGE }),
    [agentId, result]);

  useEffect(() => {
    let live = true;
    setActions(null);
    setError(null);
    load(0).then((p) => { if (live) { setActions(p.items); setTotal(p.total); } })
      .catch((e) => { if (live) { setActions([]); setTotal(0); setError(errorMessage(e, t, t("common.load_failed"))); } });
    return () => { live = false; };
  }, [load, t]);

  async function more() {
    if (!actions) return;
    setBusy(true);
    try {
      const p = await load(actions.length);
      // one recorded meanwhile moves the pages: none is shown twice
      const known = new Set(actions.map((a) => a.id));
      setActions([...actions, ...p.items.filter((a) => !known.has(a.id))]);
      setTotal(p.total);
    } catch (e) {
      setError(errorMessage(e, t, t("common.load_failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel ag-section" aria-labelledby="activity-title">
      <div className="panel-header">
        <h2 id="activity-title">{t("agents.activity_title")}</h2>
        <select aria-label={t("agents.activity_filter")} value={result} onChange={(e) => setResult(e.target.value)}>
          <option value="">{t("agents.result_all")}</option>
          {RESULTS.map((r) => <option key={r} value={r}>{t(`agents.result_${r}`)}</option>)}
        </select>
      </div>
      {error && <p className="error-text" style={{ padding: "0 18px" }}>{error}</p>}
      {actions === null ? <p className="hint-text" style={{ padding: "0 18px" }}>{t("common.loading")}</p>
        : <ActionsTable actions={actions} empty={result ? t("agents.activity_none") : t("chains.no_actions")} />}
      {actions !== null && actions.length > 0 && (
        <div className="ag-more">
          <span className="hint-text">{t("agents.activity_shown", { shown: actions.length, total })}</span>
          {actions.length < total && (
            <button type="button" className="btn btn-sm" disabled={busy} onClick={more}>{t("agents.activity_older")}</button>
          )}
        </div>
      )}
    </section>
  );
}
