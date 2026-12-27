"use client";

// A compliance report as it is handed to an auditor: whose it is, what it
// covers, what is open, and every requirement with the evidence behind it.
// Everything shown is in the report's frozen content, nothing is looked up.

import React from "react";
import { useTranslation } from "react-i18next";
import {
  STATUSES, STATUS_PILL, openFindings, startsLater,
  type Attestation, type CStatus, type ComplianceReportT, type RequirementResult,
} from "@/lib/compliance_api";

export function ComplianceReport({ rep }: { rep: ComplianceReportT }) {
  const { t, i18n } = useTranslation();
  const c = rep.content;
  const day = (iso: string) => new Date(iso).toLocaleDateString(i18n.language, { dateStyle: "long", timeZone: "UTC" });
  const pill = (s: CStatus) => <span className={`pill ${STATUS_PILL[s]}`}>{t(`compliance.status_${s}`)}</span>;
  const findings = openFindings(c);
  const systems = c.scope?.systems;

  const attested = (a: Attestation) => (
    <div className="cr-small">
      {t("compliance.attested_by", {
        status: t(`compliance.att_${a.status === "not_applicable" ? "na" : a.status}`),
        name: c.people?.[String(a.attested_by)] ?? `#${a.attested_by}`, date: day(a.attested_at),
      })}
      {a.valid_until ? ` · ${t("compliance.until")} ${day(a.valid_until)}` : ""}
      {a.note ? ` · ${a.note}` : ""}
    </div>
  );

  const requirement = (r: RequirementResult) => (
    <tr key={r.id}>
      <td className="cr-status">{pill(r.status)}</td>
      <td className="cr-ref">{r.ref}</td>
      <td>
        <strong>{t(`compliance.req.${r.id}`, r.title)}</strong>
        <div>{r.detail}</div>
        {startsLater(r, c.generated_at) && (
          <div className="cr-small">
            {t("compliance.applies_from", { date: day(r.applies_from!) })}
            {r.annex_i_from ? ` · ${t("compliance.annex_i_from", { date: day(r.annex_i_from) })}` : ""}
          </div>
        )}
        {r.evidence.length > 0 && (
          <div className="cr-small">{r.evidence.map((e) => `${e.label}: ${e.value ?? "—"}`).join(" · ")}</div>
        )}
        {r.attestation && attested(r.attestation)}
        {(r.systems ?? []).map((s) => (
          <div key={s.system_id} style={{ marginTop: 5 }}>
            {pill(s.status)} {s.system}: {s.detail}
            {s.evidence.length > 0 && (
              <div className="cr-small">{s.evidence.map((e) => `${e.label}: ${e.value ?? "—"}`).join(" · ")}</div>
            )}
            {s.attestation && attested(s.attestation)}
          </div>
        ))}
      </td>
    </tr>
  );

  return (
    <>
      {!rep.integrity_ok && <div className="cr-altered" role="alert">{t("compliance.integrity_bad")}</div>}
      <h1>{t("compliance.report_title")}</h1>
      <p className="cr-org">{c.organization?.name ?? ""}</p>
      <dl className="cr-meta">
        <dt>{t("compliance.report_no")}</dt><dd>#{rep.id}</dd>
        <dt>{t("compliance.as_of")}</dt><dd>{new Date(c.generated_at).toLocaleString(i18n.language, { dateStyle: "long", timeStyle: "short", timeZone: "UTC" })} UTC</dd>
        {c.prepared_by && (
          <>
            <dt>{t("compliance.prepared_by")}</dt>
            <dd>{c.prepared_by.name ?? `#${c.prepared_by.id}`}, {t(`users.roles.${c.prepared_by.role}`, c.prepared_by.role)}</dd>
          </>
        )}
        <dt>{t("compliance.frameworks")}</dt><dd>{c.frameworks.map((f) => c.summary[f]?.name ?? f).join(", ")}</dd>
        <dt>{t("compliance.made_with")}</dt><dd>Provenza, {t("compliance.catalog")} {c.catalog_version}</dd>
        <dt>SHA-256</dt><dd className="mono" style={{ fontSize: 12 }}>{rep.sha256}</dd>
        {rep.audit_seq != null && (
          <><dt>{t("compliance.audit_record")}</dt><dd>#{rep.audit_seq}</dd></>
        )}
      </dl>
      <p className="cr-note" style={{ marginTop: 8 }}>{t("compliance.how_to_check")}</p>

      <h2>{t("compliance.sec_summary")}</h2>
      <p className="cr-note">{t("compliance.score_note")}</p>
      <div className="table-scroll">
        <table className="cr-summary">
          <thead>
            <tr>
              <th>{t("compliance.framework")}</th>
              <th className="cr-num">{t("compliance.score")}</th>
              {STATUSES.map((k) => <th key={k} className="cr-num">{t(`compliance.status_${k}`)}</th>)}
            </tr>
          </thead>
          <tbody>
            {c.frameworks.map((f) => {
              const s = c.summary[f];
              return s && (
                <tr key={f}>
                  <td><strong>{s.name}</strong><div className="cr-small">{s.ref}</div></td>
                  <td className="cr-num"><strong>{s.score == null ? "—" : `${s.score}%`}</strong></td>
                  {STATUSES.map((k) => <td key={k} className="cr-num">{s.counts[k] ?? 0}</td>)}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {systems && (
        <>
          <h2>{t("compliance.sec_scope")}</h2>
          <p className="cr-note">{t("compliance.scope_note")}</p>
          {systems.length === 0 ? <p>{t("compliance.scope_none")}</p> : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>{t("compliance.sys_name")}</th><th>{t("compliance.sys_stage")}</th><th>{t("compliance.sys_tier")}</th>
                    <th>{t("compliance.sys_roles")}</th><th>{t("compliance.sys_owner")}</th>
                  </tr>
                </thead>
                <tbody>
                  {systems.map((s) => (
                    <tr key={s.id}>
                      <td><strong>{s.name}</strong></td>
                      <td>{t(`inventory.stages.${s.stage}`, s.stage)}</td>
                      <td>{s.risk_tier ? t(`inventory.tiers.${s.risk_tier}`, s.risk_tier) : t("compliance.sys_unconfirmed")}</td>
                      <td>{s.roles.length ? s.roles.map((r) => t(`inventory.roles.${r}`, r)).join(", ") : t("compliance.sys_not_stated")}</td>
                      <td>{s.owner ?? t("compliance.sys_no_owner")}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      <h2>{t("compliance.sec_findings")}</h2>
      {findings.length === 0 ? <p>{t("compliance.findings_none")}</p> : (
        <>
          <p className="cr-note">{t("compliance.findings_note")}</p>
          <table className="cr-reqs">
            <tbody>
              {findings.map((x) => (
                <tr key={`${x.status}:${x.detail}`}>
                  <td className="cr-status">{pill(x.status)}</td>
                  <td>
                    {x.detail}
                    <div className="cr-small">{x.refs.map((r) => `${c.summary[r.framework]?.name ?? r.framework} ${r.ref}`).join(" · ")}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      <h2>{t("compliance.sec_requirements")}</h2>
      {c.frameworks.map((f) => (
        <section key={f} aria-label={c.summary[f]?.name}>
          <h3>{c.summary[f]?.name}</h3>
          <table className="cr-reqs"><tbody>{c.requirements.filter((r) => r.framework === f).map(requirement)}</tbody></table>
        </section>
      ))}

      <div className="cr-keep">
        <h2>{t("compliance.sec_legend")}</h2>
        <dl className="cr-legend">
          {STATUSES.map((s) => <React.Fragment key={s}><dt>{pill(s)}</dt><dd>{t(`compliance.means_${s}`)}</dd></React.Fragment>)}
        </dl>
        <p className="cr-note" style={{ marginTop: 16 }}>{t("compliance.disclaimer")}</p>
      </div>
    </>
  );
}
