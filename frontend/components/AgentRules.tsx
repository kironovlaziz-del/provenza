"use client";

// The agent's own files and programs (docs/egress-lockdown.md, "The agent's
// files and programs"): like its network, observed from the start - the
// directories it changed and the programs it ran outside its rules are
// listed, nothing is refused - then an administrator allows what it needs
// and enforces, each part on its own. Enforced, what it was refused shows
// here too, to be allowed with a click.

import React, { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { confirmDialog } from "@/components/Dialog";
import { errorMessage } from "@/lib/errors";
import {
  setAgentRules, type AgentNetworkT, type AgentPathSeenT, type RulesModeT,
} from "@/lib/agent_network_api";

type Part = "files" | "exec";

function RulesPart({ agentId, part, mode, allowed, seen, busy, onDone, setBusy, setError }: {
  agentId: number; part: Part; mode: RulesModeT; allowed: string[]; seen: AgentPathSeenT[]; busy: boolean;
  onDone: (n: AgentNetworkT) => void; setBusy: (b: boolean) => void; setError: (e: string | null) => void;
}) {
  const { t, i18n } = useTranslation();
  const p = `agent_rules.${part}`;
  const fmt = (iso: string) => new Date(iso).toLocaleString(i18n.language);
  const allowedSet = useMemo(() => new Set(allowed), [allowed]);
  const enforcing = mode === "enforce";
  // observe: every whole path is in by default; enforce: what was refused, none by default
  const choosable = seen.filter((s) => s.exact && !allowedSet.has(s.path));
  const [unchecked, setUnchecked] = useState<Set<string>>(new Set());
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const isChecked = (path: string) => (enforcing ? checked.has(path) : !unchecked.has(path));
  const chosen = choosable.filter((s) => isChecked(s.path)).map((s) => s.path);

  async function save(next: RulesModeT, allow?: string[], confirmText?: string) {
    if (confirmText && !await confirmDialog(confirmText, { danger: next === "enforce" })) return;
    setBusy(true);
    try {
      onDone(await setAgentRules(agentId, part, next, allow));
      setError(null);
      setChecked(new Set());
      setUnchecked(new Set());
    } catch (err) { setError(errorMessage(err, t, t("agent_net.save_failed"))); }
    finally { setBusy(false); }
  }

  function toggle(path: string, on: boolean) {
    const update = (prev: Set<string>, add: boolean) => {
      const next = new Set(prev);
      if (add) next.add(path); else next.delete(path);
      return next;
    };
    if (enforcing) setChecked((prev) => update(prev, on));
    else setUnchecked((prev) => update(prev, !on));
  }

  return (
    <div className="ag-stack">
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <div className="ag-label" style={{ margin: 0 }}>{t(`${p}_title`)}</div>
        <span className={`pill ${enforcing ? "pill-low" : mode === "observe" ? "pill-medium" : ""}`}>
          {t(`agent_rules.mode_${mode}`)}
        </span>
      </div>
      <p className="hint-text ag-small">{t(`${p}_hint`)}</p>

      {mode === "off" ? (
        <div>
          <button type="button" className="btn btn-sm" disabled={busy} onClick={() => save("observe")}>
            {t("agent_rules.observe")}
          </button>
        </div>
      ) : (
        <>
          {allowed.length > 0 && (
            <div>
              <div className="ag-label">{t("agent_rules.allowed")}</div>
              <div className="mono" style={{ fontSize: 12, lineHeight: 1.6 }}>
                {allowed.map((a) => <div key={a}>{a}</div>)}
              </div>
            </div>
          )}

          {seen.length === 0 ? (
            <p className="hint-text">{enforcing ? t(`${p}_none_refused`) : t(`${p}_none_seen`)}</p>
          ) : (
            <div className="ag-table-wrap">
              <table className="table-cards">
                <thead>
                  <tr>
                    <th aria-label={t("agent_rules.col_allow")} />
                    <th>{t(`${p}_col`)}</th>
                    <th>{t("agent_net.col_count")}</th>
                    <th>{t("agent_net.col_last")}</th>
                  </tr>
                </thead>
                <tbody>
                  {seen.map((s) => {
                    const canChoose = s.exact && !allowedSet.has(s.path);
                    return (
                      <tr key={s.path}>
                        <td data-label={t("agent_rules.col_allow")}>
                          {canChoose && (
                            <input type="checkbox" aria-label={t("agent_rules.allow_one", { path: s.path })}
                              checked={isChecked(s.path)} onChange={(e) => toggle(s.path, e.target.checked)} />
                          )}
                        </td>
                        <td data-label={t(`${p}_col`)} className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>
                          {s.path}
                          {!s.exact && <span className="hint-text" title={t("agent_rules.inexact_hint")}> ({t("agent_rules.inexact")})</span>}
                          {s.blocked && <> <span className="pill pill-critical">{t("agent_net.blocked")}</span></>}
                          {allowedSet.has(s.path) && <span className="hint-text"> ({t("agent_rules.now_allowed")})</span>}
                        </td>
                        <td data-label={t("agent_net.col_count")}>{s.count}</td>
                        <td data-label={t("agent_net.col_last")} className="mono" style={{ fontSize: 12 }}>{fmt(s.last_at)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {!enforcing && (
              <button type="button" className="btn btn-sm btn-primary"
                disabled={busy || allowed.length + chosen.length === 0}
                onClick={() => save("enforce", [...allowed, ...chosen],
                  t(`${p}_confirm_enforce`, { n: allowed.length + chosen.length }))}>
                {t(`${p}_enforce`, { n: allowed.length + chosen.length })}
              </button>
            )}
            {enforcing && chosen.length > 0 && (
              <button type="button" className="btn btn-sm" disabled={busy}
                onClick={() => save("enforce", [...allowed, ...chosen])}>
                {t("agent_rules.allow_more", { n: chosen.length })}
              </button>
            )}
            {enforcing && (
              <button type="button" className="btn btn-sm" disabled={busy}
                onClick={() => save("observe", undefined, t("agent_rules.confirm_observe"))}>
                {t("agent_rules.back_to_observe")}
              </button>
            )}
          </div>
        </>
      )}
    </div>
  );
}

export function AgentRules({ agentId, net, busy, setBusy, onChange, setError }: {
  agentId: number; net: AgentNetworkT; busy: boolean; setBusy: (b: boolean) => void;
  onChange: (n: AgentNetworkT) => void; setError: (e: string | null) => void;
}) {
  const { t } = useTranslation();
  const w = net.workload;
  if (!w) return null;
  return (
    <section className="panel ag-section">
      <div className="panel-header">
        <h2>{t("agent_rules.title")}</h2>
      </div>
      <div className="panel-body ag-stack">
        {net.running.length === 0 && <p className="hint-text">{t("agent_rules.not_contained")}</p>}
        {/* a server from before these rules sends none of them: off, nothing seen */}
        <RulesPart agentId={agentId} part="files" mode={w.files_mode ?? "off"} allowed={w.write_allow ?? []}
          seen={net.writes ?? []} busy={busy} setBusy={setBusy} onDone={onChange} setError={setError} />
        <RulesPart agentId={agentId} part="exec" mode={w.exec_mode ?? "off"} allowed={w.exec_allow ?? []}
          seen={net.programs ?? []} busy={busy} setBusy={setBusy} onDone={onChange} setError={setError} />
      </div>
    </section>
  );
}
