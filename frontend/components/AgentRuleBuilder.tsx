"use client";

import React, { useState, useEffect } from "react";
import { useTranslation } from "react-i18next";
import { ArgumentRulesEditor, argRowFromRule, argRuleFromRow, type ArgRow } from "@/components/ArgumentRulesEditor";
import { namesNobody, TASK_ROLES, taskFromRow, taskFromRule, type TaskFromRow } from "@/lib/task_from";

// The agent policy engine understands these rule keys (see
// agent_policy_engine.evaluate_custom_rule). Each builder row maps to one
// of them. The builder is the friendly face; the JSON it produces is
// exactly what the backend already consumes.
type RuleKind = "deny_tools" | "allow_only_tools" | "require_approval_tools" | "deny_action_types";

interface Row {
  kind: RuleKind;
  values: string; // comma-separated, edited as text
}

// what each rule does, in plain words (translated)
const RULE_META: { kind: RuleKind; icon: string }[] = [
  { kind: "deny_tools", icon: "🚫" },
  { kind: "require_approval_tools", icon: "⏸️" },
  { kind: "allow_only_tools", icon: "✅" },
  { kind: "deny_action_types", icon: "⛔" },
];

// ---- ASI02: argument rules (components/ArgumentRulesEditor.tsx) ----

function toList(s: string): string[] {
  return s.split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
}

/**
 * Emits a rules object like
 * { deny_tools: [...], require_approval_tools: [...], argument_rules: [...] }.
 * Value is controlled by the parent so it can also show/round-trip raw JSON.
 */
export function AgentRuleBuilder({
  value,
  onChange,
}: {
  value: Record<string, unknown>;
  onChange: (rules: Record<string, unknown>) => void;
}) {
  const { t } = useTranslation();

  // hydrate rows from the incoming value once
  const [rows, setRows] = useState<Row[]>(() => {
    const initial: Row[] = [];
    for (const { kind } of RULE_META) {
      const v = value?.[kind];
      if (Array.isArray(v) && v.length) initial.push({ kind, values: v.join(", ") });
    }
    return initial;
  });

  // keys this builder does not edit (task_from, pattern lists, ...) are kept as they are
  const [kept] = useState<Record<string, unknown>>(() => {
    const own = new Set<string>([...RULE_META.map((m) => m.kind), "argument_rules", "task_from"]);
    return Object.fromEntries(Object.entries(value || {}).filter(([k]) => !own.has(k)));
  });

  // task_from: a tool only for a task given by the people it names (lib/task_from.ts)
  const [taskFrom, setTaskFrom] = useState<TaskFromRow | null>(() =>
    value && "task_from" in value ? taskFromRow(value.task_from) : null);

  const [argRows, setArgRows] = useState<ArgRow[]>(() => {
    const v = value?.argument_rules;
    return Array.isArray(v) ? (v.map(argRowFromRule).filter(Boolean) as ArgRow[]) : [];
  });

  useEffect(() => {
    const rules: Record<string, unknown> = { ...kept };
    for (const r of rows) {
      const list = toList(r.values);
      if (list.length) rules[r.kind] = list;
    }
    const argumentRules = argRows.map(argRuleFromRow).filter(Boolean);
    if (argumentRules.length) rules.argument_rules = argumentRules;
    const tf = taskFrom ? taskFromRule(taskFrom) : null;
    if (tf) rules.task_from = tf;
    onChange(rules);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, argRows, taskFrom]);

  function addRow(kind: RuleKind) {
    setRows((rs) => [...rs, { kind, values: "" }]);
  }
  function updateRow(i: number, values: string) {
    setRows((rs) => rs.map((r, idx) => (idx === i ? { ...r, values } : r)));
  }
  function removeRow(i: number) {
    setRows((rs) => rs.filter((_, idx) => idx !== i));
  }

  const usedKinds = new Set(rows.map((r) => r.kind));

  return (
    <div>
      {rows.length === 0 && argRows.length === 0 && (
        <p className="hint-text" style={{ marginBottom: 12 }}>{t("rulebuilder.empty")}</p>
      )}

      {rows.map((row, i) => {
        const meta = RULE_META.find((m) => m.kind === row.kind)!;
        return (
          <div key={i} style={{ border: "1px solid var(--border,#e5e7eb)", borderRadius: 8, padding: 12, marginBottom: 10 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
              <strong style={{ fontSize: 14 }}>{meta.icon} {t(`rulebuilder.kind_${row.kind}`)}</strong>
              <button type="button" className="btn btn-sm" onClick={() => removeRow(i)} style={{ padding: "2px 8px" }}
                      aria-label={t("rulebuilder.remove", "Remove")}>✕</button>
            </div>
            <p className="hint-text" style={{ fontSize: 12, margin: "0 0 8px" }}>{t(`rulebuilder.hint_${row.kind}`)}</p>
            <input
              value={row.values}
              onChange={(e) => updateRow(i, e.target.value)}
              placeholder={t(`rulebuilder.ph_${row.kind}`)}
              aria-label={t(`rulebuilder.kind_${row.kind}`)}
              style={{ width: "100%" }}
            />
          </div>
        );
      })}

      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 6 }}>
        {RULE_META.filter((m) => !usedKinds.has(m.kind)).map((m) => (
          <button key={m.kind} type="button" className="btn btn-sm" onClick={() => addRow(m.kind)}>
            + {m.icon} {t(`rulebuilder.kind_${m.kind}`)}
          </button>
        ))}
      </div>

      {/* ---- who gave the task (task_from) ---- */}
      <div style={{ marginTop: 20, borderTop: "1px solid var(--border,#e5e7eb)", paddingTop: 14 }}>
        {taskFrom === null ? (
          <button type="button" className="btn btn-sm"
                  onClick={() => setTaskFrom({ patterns: "", roles: ["admin"], emails: "", effect: "deny" })}>
            + 👤 {t("rulebuilder.kind_task_from")}
          </button>
        ) : (
          <fieldset style={{ border: "1px solid var(--border,#e5e7eb)", borderRadius: 8, padding: 12 }}>
            <legend style={{ fontSize: 14, fontWeight: 600 }}>👤 {t("rulebuilder.kind_task_from")}</legend>
            <div style={{ display: "flex", justifyContent: "flex-end" }}>
              <button type="button" className="btn btn-sm" onClick={() => setTaskFrom(null)} style={{ padding: "2px 8px" }}
                      aria-label={t("rulebuilder.remove", "Remove")}>✕</button>
            </div>
            <p className="hint-text" style={{ fontSize: 12, margin: "0 0 8px" }}>{t("rulebuilder.hint_task_from")}</p>
            <div className="field">
              <label htmlFor="tf-patterns">{t("rulebuilder.tf_tools")}</label>
              <input id="tf-patterns" value={taskFrom.patterns} placeholder="payments.*, prod.deploy"
                     onChange={(e) => setTaskFrom({ ...taskFrom, patterns: e.target.value })} style={{ width: "100%" }} />
            </div>
            <div className="field" role="group" aria-labelledby="tf-roles-label">
              <span id="tf-roles-label" className="hint-text">{t("rulebuilder.tf_roles")}</span>
              {TASK_ROLES.map((role) => (
                <label key={role} className="u-flex u-items-center u-gap-6">
                  <input type="checkbox" style={{ width: "auto" }} checked={taskFrom.roles.includes(role)}
                         onChange={(e) => setTaskFrom({ ...taskFrom, roles: e.target.checked
                           ? [...taskFrom.roles, role] : taskFrom.roles.filter((r) => r !== role) })} />
                  {t(`rulebuilder.tf_role_${role}`)}
                </label>
              ))}
            </div>
            <div className="field">
              <label htmlFor="tf-emails">{t("rulebuilder.tf_emails")}</label>
              <input id="tf-emails" value={taskFrom.emails} placeholder="cfo@example.com"
                     onChange={(e) => setTaskFrom({ ...taskFrom, emails: e.target.value })} style={{ width: "100%" }} />
            </div>
            <div className="field">
              <label htmlFor="tf-effect">{t("rulebuilder.tf_effect")}</label>
              <select id="tf-effect" value={taskFrom.effect}
                      onChange={(e) => setTaskFrom({ ...taskFrom, effect: e.target.value as TaskFromRow["effect"] })}>
                <option value="deny">{t("rulebuilder.tf_effect_deny")}</option>
                <option value="approval">{t("rulebuilder.tf_effect_approval")}</option>
              </select>
            </div>
            {namesNobody(taskFrom) && <p className="hint-text" role="status">{t("rulebuilder.tf_nobody")}</p>}
          </fieldset>
        )}
      </div>

      {/* ---- argument rules (ASI02) ---- */}
      <div style={{ marginTop: 20, borderTop: "1px solid var(--border,#e5e7eb)", paddingTop: 14 }}>
        <ArgumentRulesEditor rows={argRows} onChange={setArgRows} />
      </div>
    </div>
  );
}
