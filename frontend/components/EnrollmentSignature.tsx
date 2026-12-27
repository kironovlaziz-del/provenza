"use client";

// Whether the enrollment token was signed by the administrator who issued it.
// It is signed as it is issued; when that did not work - no passkey, the
// session is not confirmed with one - it says so and can be done here.

import React, { useState } from "react";
import { useTranslation } from "react-i18next";
import { signEnrollment } from "@/lib/agent_signatures_api";
import type { EnrollmentT } from "@/lib/enrollment_api";
import { translateApiError } from "@/lib/errors";

export function EnrollmentSignature({ issued }: { issued: EnrollmentT }) {
  const { t } = useTranslation();
  const [signature, setSignature] = useState(issued.signature ?? null);
  const [problem, setProblem] = useState<unknown>(issued.signature_problem);
  const [busy, setBusy] = useState(false);

  async function sign() {
    setBusy(true);
    try {
      setSignature(await signEnrollment(issued.id));
    } catch (err) {
      setProblem((err as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail ?? "agent_signature.failed");
    } finally {
      setBusy(false);
    }
  }

  if (signature) {
    return (
      <div role="status">
        <span className="pill pill-low">✓ {t("sponsor.signed")}</span>
        <p className="hint-text ag-small" style={{ margin: "4px 0 0" }}>{t("sponsor.signed_token_hint")}</p>
      </div>
    );
  }
  return (
    <div role="status">
      <span className={`pill ${issued.signature_required ? "pill-critical" : "pill-medium"}`}>{t("sponsor.not_signed")}</span>
      <p className={issued.signature_required ? "error-text" : "hint-text ag-small"} style={{ margin: "4px 0 6px" }}>
        {t(issued.signature_required ? "sponsor.token_must_be_signed" : "sponsor.token_not_signed")}{" "}
        {problem ? translateApiError(problem, t, t("sponsor.failed")) : null}
      </p>
      <button type="button" className="btn btn-sm" disabled={busy} onClick={sign}>{t("sponsor.sign")}</button>
    </div>
  );
}
