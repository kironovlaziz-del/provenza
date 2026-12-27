"use client";

// Who added the agent and who answers for it now, and whether they signed it
// with their passkey (docs/proof-of-authority.md). The owner of an agent that
// is not signed for can do it here.

import React, { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { getAccountability, signOwner, type AccountabilityT, type AgentSignatureT } from "@/lib/agent_signatures_api";
import { useAuth } from "@/lib/auth";
import { translateApiError } from "@/lib/errors";
import { manages } from "@/lib/team_admin";

export function AgentAccountability({ agentId, teamId, keyFingerprint, retired }:
  { agentId: number; teamId?: number | null; keyFingerprint?: string | null; retired: boolean }) {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const [data, setData] = useState<AccountabilityT | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [n, setN] = useState(0);

  useEffect(() => {
    getAccountability(agentId).then(setData).catch(() => setError(t("sponsor.load_failed")));
  }, [agentId, n, t]);

  const fmt = (iso: string) => new Date(iso).toLocaleString(i18n.language);

  async function sign() {
    setBusy(true);
    setError(null);
    try {
      await signOwner(agentId);
      setN((x) => x + 1);
    } catch (err) {
      const detail = (err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail;
      setError(translateApiError(detail, t, t("sponsor.failed")));
    } finally {
      setBusy(false);
    }
  }

  const word = (s: AgentSignatureT | null) => s ? (
    <>
      <span className="pill pill-low">✓ {t("sponsor.signed")}</span>
      <div className="hint-text ag-small">{t("sponsor.signed_at", { time: fmt(s.signed_at) })}</div>
      <details className="ag-details">
        <summary>{t("sponsor.passkey")}</summary>
        <code className="ag-code">{s.passkey_fingerprint}</code>
      </details>
    </>
  ) : <span className="pill pill-neutral">{t("sponsor.not_signed")}</span>;

  const canSign = !!data && !retired && !!keyFingerprint && !data.owner.signature && manages(user, teamId)
    && user?.id === data.owner.user_id;

  return (
    <section className="panel" aria-labelledby="sponsor-title">
      <div className="panel-header"><h2 id="sponsor-title">{t("sponsor.title")}</h2></div>
      <div className="panel-body ag-stack">
        <p className="hint-text ag-small">{t("sponsor.hint")}</p>
        {data && (
          <>
            <div>
              <div className="ag-label">{t("sponsor.added_by")}</div>
              <div style={{ overflowWrap: "anywhere" }} title={data.added.email ?? undefined}>{data.added.name ?? "—"}</div>
              <div className="hint-text ag-small" style={{ marginBottom: 4 }}>
                {fmt(data.added.at)} · {t(`sponsor.how_${data.added.how}`)}
              </div>
              {word(data.added.signature)}
            </div>
            <div>
              <div className="ag-label">{t("sponsor.owner")}</div>
              <div style={{ overflowWrap: "anywhere" }} title={data.owner.email ?? undefined}>{data.owner.name ?? "—"}</div>
              {data.owner.since && (
                <div className="hint-text ag-small" style={{ marginBottom: 4 }}>{t("sponsor.since", { time: fmt(data.owner.since) })}</div>
              )}
              {word(data.owner.signature)}
              {canSign && (
                <div style={{ marginTop: 8 }}>
                  <button type="button" className="btn btn-sm btn-primary" disabled={busy} onClick={sign}>
                    {t("sponsor.sign_owner")}
                  </button>
                  <p className="hint-text ag-small" style={{ margin: "6px 0 0" }}>{t("sponsor.sign_owner_hint")}</p>
                </div>
              )}
            </div>
          </>
        )}
        {error && <p className="error-text">{error}</p>}
      </div>
    </section>
  );
}
