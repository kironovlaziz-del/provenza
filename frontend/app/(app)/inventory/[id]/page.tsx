"use client";

import Link from "next/link";
import React, { useCallback, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { useTranslation } from "react-i18next";
import { PageHeader } from "@/components/PageHeader";
import { useAuth } from "@/lib/auth";
import {
  addDataLink,
  apiErrorMessage,
  changeStage,
  confirmRisk,
  getInventoryMeta,
  getSystem,
  getSystemMetrics,
  removeDataLink,
  updateSystem,
} from "@/lib/inventory_api";
import {
  listUseCaseOptions,
  listUserOptions,
  updateSystemRefs,
  type Option,
} from "@/lib/inventory_options";
import {
  AI_ACT_ROLES,
  LIFECYCLE_STAGES,
  RISK_TIERS,
  type AIActRole,
  type AISystemT,
  type DataLinkT,
  type DataRelation,
  type InventoryMeta,
  type LifecycleStage,
  type RiskTier,
  type SystemMetrics,
} from "@/lib/inventory_types";
import { AttentionList, StagePill, TierPill } from "../InventoryBadges";
import { confirmDialog } from "@/components/Dialog";
import { getForSystem, type SystemAssessments } from "@/lib/impact_api";
import { AssurancePanel } from "@/components/inventory/AssurancePanel";

const SOURCE_PAGE: Record<string, string> = {
  agent: "/agents",
  llm_provider: "/providers",
  shadow: "/shadow-ai",
};

const FLAG_GROUPS = ["prohibited", "safety", "transparency", "modifiers"] as const;

function sameSet(a: string[], b: string[]) {
  return a.length === b.length && [...a].sort().join("|") === [...b].sort().join("|");
}

export default function InventorySystemPage() {
  const params = useParams();
  const id = Number(params?.id);
  const { t } = useTranslation();
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const canConfirm = isAdmin || user?.role === "approver";

  const [system, setSystem] = useState<AISystemT | null>(null);
  const [meta, setMeta] = useState<InventoryMeta | null>(null);
  const [users, setUsers] = useState<Option[]>([]);
  const [useCases, setUseCases] = useState<Option[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [metrics, setMetrics] = useState<SystemMetrics | null>(null);
  const [windowDays, setWindowDays] = useState(30);

  const [details, setDetails] = useState({ name: "", description: "", business_owner: "" });
  const [refs, setRefs] = useState({ owner_user_id: "", use_case_id: "" });
  const [domain, setDomain] = useState("general");
  const [flags, setFlags] = useState<string[]>([]);
  const [actRoles, setActRoles] = useState<AIActRole[]>([]);
  const [assessment, setAssessment] = useState<SystemAssessments | null>(null);
  const [tier, setTier] = useState<RiskTier>("minimal");
  const [justification, setJustification] = useState("");
  const [link, setLink] = useState({
    relation: "accesses" as DataRelation,
    external_name: "",
    contains_pii: false,
  });

  const apply = useCallback((s: AISystemT) => {
    setSystem(s);
    setDetails({ name: s.name, description: s.description ?? "", business_owner: s.business_owner ?? "" });
    setRefs({
      owner_user_id: s.owner_user_id != null ? String(s.owner_user_id) : "",
      use_case_id: s.use_case_id != null ? String(s.use_case_id) : "",
    });
    setDomain(s.domain);
    setFlags(s.risk_flags ?? []);
    setActRoles(s.ai_act_roles ?? []);
    setTier((s.suggested_risk_tier ?? "minimal") as RiskTier);
    setJustification("");
  }, []);

  useEffect(() => {
    if (!Number.isFinite(id)) return;
    getSystem(id)
      .then(apply)
      .catch((e) => setError(apiErrorMessage(e, t("inventory.load_failed", "Could not load the inventory."))));
    getInventoryMeta().then(setMeta).catch(() => undefined);
    listUseCaseOptions().then(setUseCases).catch(() => undefined);
    // admins, approvers and the oversight roles see it; for others the panel stays hidden
    getForSystem(id).then(setAssessment).catch(() => setAssessment(null));
  }, [id, apply, t]);

  useEffect(() => {
    // the user list is admin-only; others just see the owner's id
    if (isAdmin) listUserOptions().then(setUsers).catch(() => undefined);
  }, [isAdmin]);

  useEffect(() => {
    if (!Number.isFinite(id)) return;
    getSystemMetrics(id, windowDays).then(setMetrics).catch(() => setMetrics(null));
  }, [id, windowDays]);

  async function run(action: () => Promise<AISystemT>, okMessage?: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      apply(await action());
      if (okMessage) setNotice(okMessage);
    } catch (e) {
      setError(apiErrorMessage(e, t("inventory.failed", "Could not save.")));
    } finally {
      setBusy(false);
    }
  }

  if (!system) {
    return (
      <>
        <PageHeader title={t("inventory.title", "AI Inventory")} />
        <div className="content">
          <Link href="/inventory" className="btn btn-sm" style={{ marginBottom: 16 }}>
            ← {t("inventory.detail.back", "Back to inventory")}
          </Link>
          <div className="hint-text">{error ?? t("common.loading", "Loading…")}</div>
        </div>
      </>
    );
  }

  const s = system;
  const suggested = s.suggested_risk_tier ?? null;
  const needsJustification = tier !== suggested;
  const inputsChanged = domain !== s.domain || !sameSet(flags, s.risk_flags ?? []);
  const rolesChanged = !sameSet(actRoles, s.ai_act_roles ?? []);
  const refsChanged =
    refs.owner_user_id !== (s.owner_user_id != null ? String(s.owner_user_id) : "") ||
    refs.use_case_id !== (s.use_case_id != null ? String(s.use_case_id) : "");
  const prodBlockedReason = !s.confirmed_risk_tier
    ? t("inventory.detail.prod_needs_confirmation", "Confirm the risk tier before moving to production.")
    : s.confirmed_risk_tier === "unacceptable"
      ? t("inventory.detail.prod_unacceptable", "Unacceptable-risk systems cannot go to production.")
      : null;
  const domainLabel = (d: string) => t(`inventory.domains.${d}`, meta?.domains.find((x) => x.id === d)?.label ?? d);
  const sourcePage = SOURCE_PAGE[s.kind];
  // Links to Provenza's own datasets / knowledge bases date from features that
  // were removed; they are still shown, by id.
  const linkTarget = (l: DataLinkT) =>
    l.external_name ??
    (l.dataset_id != null
      ? t("inventory.detail.dataset_label", { id: l.dataset_id, defaultValue: `Dataset #${l.dataset_id}` })
      : t("inventory.detail.collection_label", { id: l.collection_id, defaultValue: `Knowledge base #${l.collection_id}` }));

  // what retiring this entry will stop (mirrors InventoryService._stop_source)
  const retireEffect: string | null = !s.source_key
    ? null
    : s.kind === "agent"
      ? t("inventory.detail.retire_agent", "The agent is retired too: its key stops working and every action it attempts is refused.")
      : s.kind === "llm_provider"
        ? t("inventory.detail.retire_provider", "The connection is disabled: requests, the gateway and the Playground stop using it.")
        : null;

  async function moveTo(stage: LifecycleStage) {
    if (stage === "retired" && retireEffect) {
      const ok = await confirmDialog(
        `${t("inventory.detail.retire_confirm", "Retire this system?")}\n\n${retireEffect}\n\n${t(
          "inventory.detail.retire_no_restart",
          "Moving it back later does not restart the source; that is done on its own page.",
        )}`,
      );
      if (!ok) return;
    }
    run(() => changeStage(s.id, stage), t("inventory.detail.saved", "Saved"));
  }

  const ownerName = (uid: number | null | undefined) =>
    uid == null ? "—" : users.find((u) => u.id === uid)?.name ?? `#${uid}`;

  return (
    <>
      <PageHeader title={s.name} />
      <div className="content">
        <Link href="/inventory" className="btn btn-sm" style={{ marginBottom: 16 }}>
          ← {t("inventory.detail.back", "Back to inventory")}
        </Link>

        {error && (
          <div className="panel" style={{ marginBottom: 16, borderColor: "var(--risk-critical)" }}>
            <div className="panel-body" style={{ color: "var(--risk-critical)" }}>{error}</div>
          </div>
        )}
        {notice && <div className="hint-text" style={{ marginBottom: 16 }}>{notice}</div>}

        {/* ---- overview ---- */}
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="panel-body" style={{ display: "flex", gap: 28, flexWrap: "wrap" }}>
            <div>
              <div className="hint-text">{t("inventory.col_kind", "Type")}</div>
              <strong>{t(`inventory.kinds.${s.kind}`, s.kind)}</strong>
            </div>
            <div>
              <div className="hint-text">{t("inventory.col_stage", "Stage")}</div>
              <StagePill stage={s.lifecycle_stage} />
            </div>
            <div>
              <div className="hint-text">{t("inventory.col_risk", "Risk tier")}</div>
              <TierPill tier={s.effective_risk_tier} confirmed={!!s.confirmed_risk_tier} />
            </div>
            <div>
              <div className="hint-text">{t("inventory.domain", "Domain")}</div>
              <strong>{domainLabel(s.domain)}</strong>
            </div>
            <div>
              <div className="hint-text">{t("inventory.detail.owner_user", "Owner")}</div>
              <strong>{ownerName(s.owner_user_id)}</strong>
            </div>
            <div>
              <div className="hint-text">{t("inventory.detail.source", "Source")}</div>
              {s.source_key ? (
                sourcePage ? (
                  <Link href={sourcePage} className="mono" style={{ fontSize: 12 }}>{s.source_key}</Link>
                ) : (
                  <span className="mono" style={{ fontSize: 12 }}>{s.source_key}</span>
                )
              ) : (
                <span>{t("inventory.detail.manual", "Added manually")}</span>
              )}
            </div>
          </div>
          {s.attention.length > 0 && (
            <div className="panel-body" style={{ paddingTop: 0 }}>
              <AttentionList items={s.attention} />
            </div>
          )}
        </div>

        {/* ---- activity & trust signals ---- */}
        {metrics && (
          <div className="panel" style={{ marginBottom: 20 }}>
            <div className="panel-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
              <h2>{t("inventory.metrics.title", "Activity")}</h2>
              <div style={{ display: "flex", gap: 6 }}>
                {[7, 30, 90].map((d) => (
                  <button
                    key={d}
                    type="button"
                    className={`btn btn-sm${d === windowDays ? " btn-primary" : ""}`}
                    onClick={() => setWindowDays(d)}
                  >
                    {t("inventory.metrics.days", { days: d, defaultValue: `${d} days` })}
                  </button>
                ))}
              </div>
            </div>
            <div className="panel-body">
              {metrics.source === null ? (
                <p className="hint-text" style={{ margin: 0 }}>
                  {t(
                    "inventory.metrics.no_source_v2",
                    "No activity source is linked to this system. Activity is tracked for agents, LLM providers and shadow-AI tools.",
                  )}
                </p>
              ) : (
                <>
                  <div style={{ display: "flex", gap: 28, flexWrap: "wrap" }}>
                    {Object.entries(metrics.counts).map(([key, value]) => (
                      <div key={key}>
                        <div className="hint-text">{t(`inventory.metrics.counts.${key}`, key)}</div>
                        <div style={{ fontSize: 22, fontWeight: 700 }}>{value}</div>
                      </div>
                    ))}
                    {Object.entries(metrics.rates).map(([key, value]) => (
                      <div key={key}>
                        <div className="hint-text">{t(`inventory.metrics.rates.${key}`, key)}</div>
                        <div style={{ fontSize: 22, fontWeight: 700 }}>
                          {key.endsWith("_rate") ? `${Math.round(value * 1000) / 10}%` : value}
                        </div>
                      </div>
                    ))}
                    <div>
                      <div className="hint-text">{t("inventory.metrics.last_activity", "Last activity")}</div>
                      <div style={{ fontSize: 14, fontWeight: 600, marginTop: 6 }}>
                        {metrics.last_activity_at
                          ? new Date(metrics.last_activity_at).toLocaleString()
                          : t("inventory.metrics.never", "Never")}
                      </div>
                    </div>
                  </div>
                  {metrics.signals.length > 0 && (
                    <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 14 }}>
                      {metrics.signals.map((sig) => (
                        <div
                          key={sig}
                          style={{
                            padding: "8px 12px",
                            borderRadius: "var(--radius)",
                            fontSize: 13,
                            background: "rgba(245,158,11,0.12)",
                            color: "var(--risk-medium)",
                          }}
                        >
                          ● {t(`inventory.metrics.signals.${sig}`, sig)}
                        </div>
                      ))}
                    </div>
                  )}
                  <p className="hint-text" style={{ marginBottom: 0, marginTop: 12 }}>
                    {t("inventory.metrics.hint", "Signals are prompts for a reviewer, not verdicts.")}
                  </p>
                </>
              )}
            </div>
          </div>
        )}

        {/* ---- risk classification ---- */}
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="panel-header">
            <h2>{t("inventory.detail.risk_title", "EU AI Act risk classification")}</h2>
          </div>
          <div className="panel-body">
            <div style={{ display: "flex", gap: 28, flexWrap: "wrap", marginBottom: 12 }}>
              <div>
                <div className="hint-text">{t("inventory.detail.suggested", "Suggested")}</div>
                <TierPill tier={suggested} />
              </div>
              <div>
                <div className="hint-text">{t("inventory.detail.confirmed", "Confirmed")}</div>
                {s.confirmed_risk_tier ? (
                  <TierPill tier={s.confirmed_risk_tier} confirmed />
                ) : (
                  <span className="hint-text">{t("inventory.detail.not_confirmed", "Not confirmed")}</span>
                )}
              </div>
              {s.risk_confirmed_at && (
                <div>
                  <div className="hint-text">&nbsp;</div>
                  <span className="hint-text">
                    {t("inventory.detail.confirmed_by_name", {
                      name: ownerName(s.risk_confirmed_by),
                      date: new Date(s.risk_confirmed_at).toLocaleString(),
                      defaultValue: `Confirmed by ${ownerName(s.risk_confirmed_by)} on ${new Date(s.risk_confirmed_at).toLocaleString()}`,
                    })}
                  </span>
                </div>
              )}
            </div>

            {s.risk_justification && (
              <div style={{ marginBottom: 12 }}>
                <div className="hint-text">{t("inventory.detail.justification", "Justification")}</div>
                <div>{s.risk_justification}</div>
              </div>
            )}

            {s.risk_assessment && (
              <>
                <div className="hint-text" style={{ marginBottom: 6 }}>{t("inventory.detail.rationale", "Why")}</div>
                <ul style={{ margin: "0 0 12px 18px", padding: 0 }}>
                  {s.risk_assessment.rationale.map((r, i) => (
                    <li key={i} style={{ marginBottom: 4 }}>
                      <TierPill tier={r.tier} confirmed /> <span style={{ fontSize: 13 }}>{r.reference}</span>
                    </li>
                  ))}
                </ul>
                {s.risk_assessment.notes.length > 0 && (
                  <>
                    <div className="hint-text" style={{ marginBottom: 6 }}>{t("inventory.detail.notes", "Notes")}</div>
                    <ul style={{ margin: "0 0 12px 18px", padding: 0 }}>
                      {s.risk_assessment.notes.map((n, i) => (
                        <li key={i} className="hint-text" style={{ marginBottom: 4 }}>{n}</li>
                      ))}
                    </ul>
                  </>
                )}
              </>
            )}

            {canConfirm && (
              <div style={{ borderTop: "1px solid var(--border, #334155)", paddingTop: 12, marginTop: 8 }}>
                <h3 style={{ fontSize: 14, margin: "0 0 8px" }}>{t("inventory.detail.confirm_title", "Confirm the risk tier")}</h3>
                <p className="hint-text" style={{ marginTop: 0 }}>
                  {t(
                    "inventory.detail.disclaimer",
                    "The classifier only suggests a tier. The decision and its justification are yours and are recorded in the audit log.",
                  )}
                </p>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="confirm-tier">{t("inventory.detail.confirm_tier", "Tier")}</label>
                    <select id="confirm-tier" value={tier} onChange={(e) => setTier(e.target.value as RiskTier)}>
                      {RISK_TIERS.map((x) => (
                        <option key={x} value={x}>
                          {t(`inventory.tiers.${x}`, x)}
                          {x === suggested ? ` (${t("inventory.detail.suggested", "Suggested").toLowerCase()})` : ""}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field" style={{ flex: 2 }}>
                    <label htmlFor="confirm-just">
                      {t("inventory.detail.confirm_justification", "Justification")}
                      {needsJustification ? " *" : ""}
                    </label>
                    <textarea
                      id="confirm-just"
                      rows={2}
                      maxLength={2000}
                      value={justification}
                      onChange={(e) => setJustification(e.target.value)}
                    />
                    {needsJustification && (
                      <div className="hint-text">
                        {t(
                          "inventory.detail.confirm_justification_required",
                          "Required because the tier differs from the suggestion.",
                        )}
                      </div>
                    )}
                  </div>
                </div>
                <button
                  className="btn btn-primary btn-sm"
                  disabled={busy || (needsJustification && !justification.trim())}
                  onClick={() =>
                    run(() => confirmRisk(s.id, tier, justification.trim() || undefined), t("inventory.detail.saved", "Saved"))
                  }
                >
                  {t("inventory.detail.confirm_submit", "Confirm tier")}
                </button>
              </div>
            )}
          </div>
        </div>

        {/* ---- impact assessment ---- */}
        {assessment && (
          <div className="panel" style={{ marginBottom: 20 }}>
            <div className="panel-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12 }}>
              <h2>{t("ia.title", "Impact assessment")}</h2>
              <Link href={`/inventory/${s.id}/assessment`} className="btn btn-sm btn-primary">
                {assessment.approved || assessment.draft ? t("ia.open", "Open") : t("ia.start", "Start the assessment")}
              </Link>
            </div>
            <div className="panel-body hint-text" style={{ paddingTop: 0 }}>
              {assessment.approved
                ? `${t("ia.approved_v", "Approved")} v${assessment.approved.version} · ${t("ia.review_due", "Review due")} ${assessment.approved.review_due ? new Date(assessment.approved.review_due).toLocaleDateString() : "—"}`
                : assessment.draft
                  ? `${t("ia.draft_v", "Draft")} v${assessment.draft.version} · ${t("ia.not_approved", "Not approved yet")}`
                  : t("ia.none", "Not assessed yet. One questionnaire covers ISO/IEC 42005, the DPIA and the FRIA.")}
            </div>
          </div>
        )}

        {/* ---- testing and assurance ---- */}
        <AssurancePanel systemId={s.id} />

        {/* ---- our role under the EU AI Act ---- */}
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="panel-header">
            <h2>{t("inventory.roles.title", "Our role under the EU AI Act")}</h2>
          </div>
          <div className="panel-body">
            <p className="hint-text" style={{ marginTop: 0 }}>
              {t("inventory.roles.hint", "It decides which obligations apply to this system on the Compliance page. Building a system and using it yourself makes you both provider and deployer. Until a role is chosen, every obligation applies.")}
            </p>
            {AI_ACT_ROLES.map((r) => (
              <label key={r} style={{ display: "flex", gap: 8, alignItems: "flex-start", marginBottom: 6, cursor: isAdmin ? "pointer" : "default" }}>
                <input type="checkbox" disabled={!isAdmin} checked={actRoles.includes(r)} style={{ marginTop: 3, width: "auto" }}
                  onChange={(e) => setActRoles((cur) => (e.target.checked ? [...cur, r] : cur.filter((x) => x !== r)))} />
                <span>
                  {t(`inventory.roles.${r}`, r)}
                  <span className="hint-text" style={{ display: "block", fontSize: 12 }}>{t(`inventory.roles.${r}_hint`, "")}</span>
                </span>
              </label>
            ))}
            {isAdmin && (
              <button className="btn btn-primary btn-sm" disabled={busy || !rolesChanged}
                onClick={() => run(() => updateSystem(s.id, { ai_act_roles: actRoles }), t("inventory.detail.saved", "Saved"))}>
                {t("inventory.roles.save", "Save roles")}
              </button>
            )}
          </div>
        </div>

        {/* ---- classification inputs ---- */}
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="panel-header">
            <h2>{t("inventory.detail.inputs_title", "Classification inputs")}</h2>
          </div>
          <div className="panel-body">
            <p className="hint-text" style={{ marginTop: 0 }}>
              {t("inventory.detail.inputs_hint", "The domain and the flags below drive the suggested tier.")}
            </p>
            <div className="field" style={{ maxWidth: 420 }}>
              <label htmlFor="inp-domain">{t("inventory.domain", "Domain")}</label>
              <select id="inp-domain" value={domain} disabled={!isAdmin} onChange={(e) => setDomain(e.target.value)}>
                {(meta?.domains ?? []).map((d) => (
                  <option key={d.id} value={d.id}>
                    {domainLabel(d.id)}
                    {d.annex_iii ? " · Annex III" : ""}
                  </option>
                ))}
              </select>
            </div>
            {meta &&
              FLAG_GROUPS.map((group) => (
                <div key={group} style={{ marginBottom: 12 }}>
                  <div style={{ fontWeight: 600, fontSize: 13, margin: "8px 0 6px" }}>
                    {t(`inventory.flag_groups.${group}`, group)}
                  </div>
                  {Object.entries(meta.flags[group]).map(([flag, reference]) => (
                    <label
                      key={flag}
                      style={{ display: "flex", gap: 8, alignItems: "flex-start", marginBottom: 6, cursor: isAdmin ? "pointer" : "default" }}
                    >
                      <input
                        type="checkbox"
                        disabled={!isAdmin}
                        checked={flags.includes(flag)}
                        onChange={(e) =>
                          setFlags((cur) => (e.target.checked ? [...cur, flag] : cur.filter((f) => f !== flag)))
                        }
                        style={{ marginTop: 3, width: "auto" }}
                      />
                      <span>
                        {t(`inventory.flags.${flag}`, flag)}
                        <span className="hint-text" style={{ display: "block", fontSize: 12 }}>{reference}</span>
                      </span>
                    </label>
                  ))}
                </div>
              ))}
            {isAdmin && (
              <>
                {inputsChanged && s.confirmed_risk_tier && (
                  <p style={{ color: "var(--risk-medium)", fontSize: 13 }}>
                    {t("inventory.detail.inputs_reset_warning", "Saving will reset the current human confirmation.")}
                  </p>
                )}
                <button
                  className="btn btn-primary btn-sm"
                  disabled={busy || !inputsChanged}
                  onClick={() => run(() => updateSystem(s.id, { domain, risk_flags: flags }), t("inventory.detail.saved", "Saved"))}
                >
                  {t("inventory.detail.inputs_save", "Save and reclassify")}
                </button>
              </>
            )}
          </div>
        </div>

        {/* ---- lifecycle ---- */}
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="panel-header">
            <h2>{t("inventory.detail.lifecycle_title", "Lifecycle")}</h2>
          </div>
          <div className="panel-body">
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
              {LIFECYCLE_STAGES.map((stage) => {
                const current = stage === s.lifecycle_stage;
                const blocked = stage === "production" && !!prodBlockedReason;
                return (
                  <button
                    key={stage}
                    className={`btn btn-sm${current ? " btn-primary" : ""}`}
                    disabled={!isAdmin || busy || current || blocked}
                    title={blocked ? prodBlockedReason ?? undefined : undefined}
                    onClick={() => moveTo(stage)}
                  >
                    {t(`inventory.stages.${stage}`, stage)}
                  </button>
                );
              })}
            </div>
            {prodBlockedReason && s.lifecycle_stage !== "production" && (
              <p className="hint-text" style={{ marginBottom: 0 }}>{prodBlockedReason}</p>
            )}
            {retireEffect && s.lifecycle_stage !== "retired" && (
              <p className="hint-text" style={{ marginBottom: 0, fontSize: 12 }}>
                {t("inventory.detail.retire_hint", "Retiring:")} {retireEffect}
              </p>
            )}
            {s.lifecycle_stage === "retired" && retireEffect && (
              <p className="hint-text" style={{ marginBottom: 0, fontSize: 12 }}>
                {t(
                  "inventory.detail.retired_note",
                  "Moving the entry back does not restart the source; re-enable it on its own page.",
                )}
              </p>
            )}
          </div>
        </div>

        {/* ---- details ---- */}
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="panel-header">
            <h2>{t("inventory.detail.details_title", "Details")}</h2>
          </div>
          <div className="panel-body">
            <div className="form-row">
              <div className="field">
                <label htmlFor="d-name">{t("inventory.name", "Name")}</label>
                <input
                  id="d-name"
                  disabled={!isAdmin}
                  maxLength={255}
                  value={details.name}
                  onChange={(e) => setDetails({ ...details, name: e.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="d-owner">{t("inventory.detail.owner", "Business owner")}</label>
                <input
                  id="d-owner"
                  disabled={!isAdmin}
                  maxLength={255}
                  value={details.business_owner}
                  onChange={(e) => setDetails({ ...details, business_owner: e.target.value })}
                />
              </div>
            </div>
            <div className="field">
              <label htmlFor="d-desc">{t("inventory.description", "Description")}</label>
              <textarea
                id="d-desc"
                rows={3}
                disabled={!isAdmin}
                value={details.description}
                onChange={(e) => setDetails({ ...details, description: e.target.value })}
              />
            </div>
            {isAdmin && (
              <button
                className="btn btn-primary btn-sm"
                disabled={busy || !details.name.trim()}
                onClick={() =>
                  run(
                    () =>
                      updateSystem(s.id, {
                        name: details.name.trim(),
                        description: details.description || null,
                        business_owner: details.business_owner || null,
                      }),
                    t("inventory.detail.saved", "Saved"),
                  )
                }
              >
                {t("inventory.detail.save", "Save")}
              </button>
            )}

            <div style={{ borderTop: "1px solid var(--border, #334155)", paddingTop: 12, marginTop: 16 }}>
              <h3 style={{ fontSize: 14, margin: "0 0 8px" }}>{t("inventory.detail.refs_title", "Accountability")}</h3>
              <div className="form-row">
                <div className="field">
                  <label htmlFor="d-owner-user">{t("inventory.detail.owner_user", "Owner")}</label>
                  {isAdmin ? (
                    <select id="d-owner-user" value={refs.owner_user_id} onChange={(e) => setRefs({ ...refs, owner_user_id: e.target.value })}>
                      <option value="">—</option>
                      {users.map((u) => (
                        <option key={u.id} value={u.id}>{u.name}</option>
                      ))}
                      {refs.owner_user_id && !users.some((u) => String(u.id) === refs.owner_user_id) && (
                        <option value={refs.owner_user_id}>#{refs.owner_user_id}</option>
                      )}
                    </select>
                  ) : (
                    <div>{ownerName(s.owner_user_id)}</div>
                  )}
                </div>
                <div className="field">
                  <label htmlFor="d-use-case">{t("inventory.detail.use_case", "Use case")}</label>
                  <select
                    id="d-use-case"
                    disabled={!isAdmin}
                    value={refs.use_case_id}
                    onChange={(e) => setRefs({ ...refs, use_case_id: e.target.value })}
                  >
                    <option value="">—</option>
                    {useCases.map((u) => (
                      <option key={u.id} value={u.id}>{u.name}</option>
                    ))}
                    {refs.use_case_id && !useCases.some((u) => String(u.id) === refs.use_case_id) && (
                      <option value={refs.use_case_id}>#{refs.use_case_id}</option>
                    )}
                  </select>
                </div>
              </div>
              {isAdmin && (
                <button
                  className="btn btn-primary btn-sm"
                  disabled={busy || !refsChanged}
                  onClick={() =>
                    run(
                      () =>
                        updateSystemRefs(s.id, {
                          owner_user_id: refs.owner_user_id ? Number(refs.owner_user_id) : null,
                          use_case_id: refs.use_case_id ? Number(refs.use_case_id) : null,
                        }),
                      t("inventory.detail.saved", "Saved"),
                    )
                  }
                >
                  {t("inventory.detail.save", "Save")}
                </button>
              )}
            </div>
          </div>
        </div>

        {/* ---- data ---- */}
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="panel-header">
            <h2>{t("inventory.detail.data_title", "Data")}</h2>
          </div>
          <div className="panel-body">
            {s.data_protection_notes.length > 0 && (
              <div style={{ marginBottom: 12, color: "var(--risk-medium)", fontSize: 13 }}>
                {s.data_protection_notes.map((n, i) => (
                  <div key={i}>● {n}</div>
                ))}
              </div>
            )}
            {s.data_links.length === 0 ? (
              <p className="hint-text">{t("inventory.detail.data_empty", "No data links yet.")}</p>
            ) : (
              <div style={{ maxHeight: 320, overflowY: "auto", marginBottom: 12 }}>
                <table>
                  <thead>
                    <tr>
                      <th>{t("inventory.detail.relation", "Relation")}</th>
                      <th>{t("inventory.detail.target", "Data")}</th>
                      <th>{t("inventory.detail.pii", "Personal data")}</th>
                      {isAdmin && <th />}
                    </tr>
                  </thead>
                  <tbody>
                    {s.data_links.map((l) => (
                      <tr key={l.id}>
                        <td>{t(`inventory.detail.relations.${l.relation}`, l.relation)}</td>
                        <td>{linkTarget(l)}</td>
                        <td>{l.contains_pii ? t("inventory.detail.yes", "Yes") : t("inventory.detail.no", "No")}</td>
                        {isAdmin && (
                          <td>
                            <button className="btn btn-sm" disabled={busy} onClick={() => run(() => removeDataLink(s.id, l.id))}>
                              {t("inventory.detail.remove", "Remove")}
                            </button>
                          </td>
                        )}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {isAdmin && (
              <div style={{ borderTop: "1px solid var(--border, #334155)", paddingTop: 12 }}>
                <h3 style={{ fontSize: 14, margin: "0 0 8px" }}>{t("inventory.detail.add_link", "Add data link")}</h3>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="l-rel">{t("inventory.detail.relation", "Relation")}</label>
                    <select
                      id="l-rel"
                      value={link.relation}
                      onChange={(e) => setLink({ ...link, relation: e.target.value as DataRelation })}
                    >
                      <option value="accesses">{t("inventory.detail.relations.accesses", "Has access to")}</option>
                      <option value="trained_on">{t("inventory.detail.relations.trained_on", "Trained on")}</option>
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="l-ext">{t("inventory.detail.external_name", "Name of the source")}</label>
                    <input
                      id="l-ext"
                      maxLength={255}
                      value={link.external_name}
                      placeholder={t("inventory.detail.external_placeholder", "e.g. CRM database, S3 bucket, HR file share")}
                      onChange={(e) => setLink({ ...link, external_name: e.target.value })}
                    />
                  </div>
                </div>
                <label style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: 10 }}>
                  <input
                    type="checkbox"
                    checked={link.contains_pii}
                    onChange={(e) => setLink({ ...link, contains_pii: e.target.checked })}
                    style={{ width: "auto" }}
                  />
                  {t("inventory.detail.contains_pii", "Contains personal data (PII)")}
                </label>
                <button
                  className="btn btn-primary btn-sm"
                  disabled={busy || !link.external_name.trim()}
                  onClick={() =>
                    run(async () => {
                      const updated = await addDataLink(s.id, {
                        relation: link.relation,
                        contains_pii: link.contains_pii,
                        external_name: link.external_name.trim(),
                      });
                      setLink({ ...link, external_name: "", contains_pii: false });
                      return updated;
                    })
                  }
                >
                  {t("inventory.detail.add_link", "Add data link")}
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
