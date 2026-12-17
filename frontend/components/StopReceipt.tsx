"use client";

// The receipt of one stop (backend services/stop_receipt.py): which
// enforcement points acknowledged it, each signed with its own key, which
// were not reached, and what the server did itself; the sealed proof for
// tools/provenza_audit.py stop.

import React, { useCallback, useEffect, useState } from "react";
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { errorMessage as apiError } from "@/lib/errors";
import { downloadJson } from "@/lib/gateways_api";
import { stopProof, stopReceipt, type StopAckT, type StopReceiptT } from "@/lib/kill_switch_api";

const PILL: Record<StopAckT["status"], string> = {
  acknowledged: "pill-low", late: "pill-medium", expected: "pill-neutral", no_key: "pill-neutral",
};

function holdsText(h: Record<string, unknown> | null, t: TFunction) {
  if (!h) return "";
  if (h.refuses === "all") return t("ks.rc.holds_all");
  if (h.refuses === "agents") return t("ks.rc.holds_agents", { count: (h.agents as unknown[] | undefined)?.length ?? 0 });
  const w = (h.workloads as { processes?: string }[] | undefined) ?? [];
  if (w.length === 0) return t("ks.rc.holds_none_here");
  return t("ks.rc.holds_workloads", {
    count: w.length, killed: w.filter((x) => x.processes === "killed").length,
    frozen: w.filter((x) => x.processes === "frozen").length,
    not_stopped: w.filter((x) => x.processes === "not_stopped").length,
  });
}

export function StopReceipt({ stopId }: { stopId: number }) {
  const { t, i18n } = useTranslation();
  const [data, setData] = useState<StopReceiptT | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const load = useCallback(() => {
    stopReceipt(stopId).then(setData).catch((err) => setError(apiError(err, t, t("ks.load_failed"))));
  }, [stopId, t]);
  useEffect(load, [load]);
  // while points may still answer, look again
  useEffect(() => {
    if (!data || data.receipt || !data.due_at) return;
    const id = window.setTimeout(load, 5000);
    return () => window.clearTimeout(id);
  }, [data, load]);

  async function proof() {
    setNote(null);
    try {
      downloadJson(`stop-${stopId}.json`, await stopProof(stopId));
    } catch (err) {
      setNote(apiError(err, t, t("ks.rc.proof_later")));
    }
  }

  if (error) return <p className="hint-text ag-small">{error}</p>;
  if (!data) return <p className="hint-text ag-small">…</p>;
  if (!data.due_at) return <p className="hint-text ag-small">{t("ks.rc.none")}</p>;
  const fmt = (iso: string | null) => (iso ? new Date(iso).toLocaleString(i18n.language) : "—");
  const acks = data.acknowledgements;
  const answered = acks.filter((a) => a.status === "acknowledged" || a.status === "late").length;
  const r = data.receipt;
  return (
    <div className="ag-stack" style={{ gap: 6 }}>
      <div className="ag-small">
        {r
          ? t("ks.rc.made", { answered: r.points.filter((p) => p.result === "acknowledged").length, total: r.points.length,
            when: fmt(r.made_at) })
          : t("ks.rc.waiting", { answered, total: acks.length, when: fmt(data.due_at) })}
      </div>
      {r && (
        <div className="hint-text ag-small">
          {t("ks.rc.server", { closed: r.server.approvals_closed.length, voided: r.server.approvals_voided.length })}
          {" "}{r.policy_release ? t("ks.rc.keys_signed", { n: r.policy_release.number }) : t("ks.rc.keys_unsigned")}
        </div>
      )}
      {acks.length > 0 && (
        <ul className="ag-small" style={{ margin: 0, paddingLeft: 18 }}>
          {acks.map((a) => (
            <li key={`${a.point}-${a.point_id}`}>
              <span className={`pill ${PILL[a.status]}`}>{t(`ks.rc.status.${a.status}`)}</span>{" "}
              {t(`ks.rc.point.${a.point}`)} {a.name ?? `#${a.point_id}`}
              {a.received_at && <span className="hint-text"> · {fmt(a.received_at)}</span>}
              {a.holds && <span className="hint-text"> · {holdsText(a.holds, t)}</span>}
            </li>
          ))}
        </ul>
      )}
      {r && (
        <div className="ag-actions">
          <button className="btn btn-sm" type="button" onClick={proof}>{t("ks.rc.download")}</button>
          <span className="hint-text ag-small">{t("ks.rc.verify_hint", { id: stopId })}</span>
        </div>
      )}
      {note && <p className="hint-text ag-small">{note}</p>}
    </div>
  );
}

/** The receipt behind a disclosure, loaded only when opened. */
export function StopReceiptDetails({ stopId }: { stopId: number }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  return (
    <details className="ag-details" onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
      <summary>{t("ks.rc.title")}</summary>
      {open && <StopReceipt stopId={stopId} />}
    </details>
  );
}
