"use client";

import Link from "next/link";
import React, { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { useTranslation } from "react-i18next";
import { ComplianceReport } from "@/components/ComplianceReport";
import { complianceError, getReport, getReportFile, type ComplianceReportT } from "@/lib/compliance_api";
import { downloadEvidence } from "@/lib/ed25519_verify";
import "./report.css";

export default function ComplianceReportPage() {
  const params = useParams();
  const id = Number(params?.id);
  const { t } = useTranslation();
  const [rep, setRep] = useState<ComplianceReportT | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!Number.isFinite(id)) return;
    getReport(id).then(setRep).catch((e) => setError(complianceError(e, t("compliance.load_failed"))));
  }, [id, t]);

  // browsers name the PDF after the page
  useEffect(() => {
    if (!rep) return;
    const before = document.title;
    document.title = `Compliance report ${rep.id}${rep.content.organization ? ` - ${rep.content.organization.name}` : ""} - ${rep.content.generated_at.slice(0, 10)}`;
    return () => { document.title = before; };
  }, [rep]);

  async function download() {
    setError(null);
    try {
      downloadEvidence(await getReportFile(id), `provenza-compliance-report-${id}.json`);
    } catch (e) {
      setError(complianceError(e, t("compliance.load_failed")));
    }
  }

  if (!rep) return <div className="content"><div className="hint-text">{error ?? t("common.loading")}</div></div>;
  return (
    <div className="content compliance-report">
      <div className="no-print cr-tools">
        <Link href="/compliance" className="btn btn-sm">← {t("compliance.back")}</Link>
        <button type="button" className="btn btn-sm btn-primary" onClick={() => window.print()}>{t("compliance.print")}</button>
        <button type="button" className="btn btn-sm" onClick={download}>{t("compliance.file")}</button>
      </div>
      {error && <p className="error-text no-print" role="alert">{error}</p>}
      <ComplianceReport rep={rep} />
    </div>
  );
}
