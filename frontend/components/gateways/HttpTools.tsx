"use client";

// HTTP tools: an external API as a tool the agent can only reach through
// Provenza. The address and the credential stay here; the agent sends the
// tool name and arguments (agent.invoke in the SDKs), Provenza checks, calls
// and records. Saving a tool pins its definition in the Tool Registry.
// A tool can name where the state its call depends on is read: the gateway
// reads it right before the check, and an approval holds only in that state.

import React, { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { EmptyRow } from "@/components/EmptyRow";
import { Hint } from "@/components/Hint";
import { Form } from "@/components/Form";
import { SealedCredential, sealNew } from "@/components/gateways/SealedCredential";
import { errorMessage } from "@/lib/errors";
import { pointerProblem, stateUrlProblem } from "@/lib/state_source";
import {
  apiUrl,
  createHttpTool,
  HttpMethod,
  HttpTool,
  listHttpTools,
  updateHttpTool,
} from "@/lib/gateways_api";

const METHODS: HttpMethod[] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const EMPTY = {
  name: "", description: "", method: "POST" as HttpMethod, url: "", input_schema: "",
  auth_header: "Authorization", auth_secret: "", timeout_seconds: 30, send_permit: true,
  body_encoding: "json" as "json" | "form", state_url: "", state_pointer: "",
};
const BODY_METHODS: HttpMethod[] = ["POST", "PUT", "PATCH"];

/** The state fields of a tool, with what is wrong with them said before saving. */
function StateFields({ idPrefix, stateUrl, pointer, toolUrl, schema, onChange }: {
  idPrefix: string; stateUrl: string; pointer: string; toolUrl: string; schema: Record<string, unknown> | null;
  onChange: (stateUrl: string, pointer: string) => void;
}) {
  const { t } = useTranslation();
  const urlProblem = stateUrlProblem(stateUrl, toolUrl, schema);
  const ptrProblem = pointerProblem(pointer);
  return (
    <>
      <div className="field">
        <label htmlFor={`${idPrefix}-state-url`}>{t("gw.http.state_url")}</label>
        <input id={`${idPrefix}-state-url`} type="text" maxLength={500} value={stateUrl}
               placeholder="https://crm.example.com/api/customers/{id}" aria-describedby={`${idPrefix}-state-hint`}
               aria-invalid={urlProblem ? true : undefined}
               onChange={(e) => onChange(e.target.value, pointer)} />
        {urlProblem && <p className="error-text" role="alert">{t(`gw.http.${urlProblem}`)}</p>}
      </div>
      <div className="field" style={{ maxWidth: 260 }}>
        <label htmlFor={`${idPrefix}-state-pointer`}>{t("gw.http.state_pointer")}</label>
        <input id={`${idPrefix}-state-pointer`} className="u-mono" maxLength={200} value={pointer} placeholder="/status"
               disabled={!stateUrl} aria-invalid={ptrProblem ? true : undefined}
               onChange={(e) => onChange(stateUrl, e.target.value)} />
        {ptrProblem && <p className="error-text" role="alert">{t("gw.http.pointer_format")}</p>}
      </div>
      <p className="hint-text" id={`${idPrefix}-state-hint`}>{t("gw.http.state_hint")}</p>
    </>
  );
}

function stateOk(stateUrl: string, pointer: string, toolUrl: string, schema: Record<string, unknown> | null) {
  return !stateUrlProblem(stateUrl, toolUrl, schema) && !pointerProblem(stateUrl ? pointer : "");
}

export function HttpTools() {
  const { t } = useTranslation();
  const [tools, setTools] = useState<HttpTool[]>([]);
  const [loading, setLoading] = useState(true);
  const [form, setForm] = useState(EMPTY);
  const [showForm, setShowForm] = useState(false);
  const [busy, setBusy] = useState<number | "new" | null>(null);
  const [error, setError] = useState<string | null>(null);
  // the tool whose state source is being edited, and the fields as typed
  const [editing, setEditing] = useState<{ id: number; stateUrl: string; pointer: string } | null>(null);

  const refresh = () => listHttpTools().then(setTools).finally(() => setLoading(false));
  useEffect(() => { refresh(); }, []);

  async function act(id: number | "new", fn: () => Promise<unknown>) {
    setBusy(id);
    setError(null);
    try {
      await fn();
      await refresh();
    } catch (e) {
      setError(errorMessage(e, t, t("gw.failed")));
    } finally {
      setBusy(null);
    }
  }

  function schemaOf(text: string): Record<string, unknown> | null {
    if (!text.trim()) return null;
    try {
      return JSON.parse(text);
    } catch {
      throw new Error(t("gw.http.schema_invalid"));
    }
  }

  return (
    <>
      <Hint text={t("gw.http.hint", { url: apiUrl("/http-tools/call") })} />
      <div className="u-btn-row u-mb-16">
        <button className="btn btn-primary btn-sm" onClick={() => setShowForm((v) => !v)}>
          {showForm ? t("common.cancel") : t("gw.http.add")}
        </button>
      </div>

      {showForm && (
        <div className="panel u-mb-16">
          <div className="panel-header"><h2>{t("gw.http.add")}</h2></div>
          <div className="panel-body">
            <Form onSubmit={(e) => {
              e.preventDefault();
              let schema: Record<string, unknown> | null;
              try {
                schema = schemaOf(form.input_schema);
              } catch (err) {
                setError((err as Error).message);
                return;
              }
              if (!stateOk(form.state_url, form.state_pointer, form.url, schema)) return;
              act("new", async () => {
                const { auth_secret, state_url, state_pointer, ...fields } = form;
                const body_encoding = BODY_METHODS.includes(fields.method) ? fields.body_encoding : "json";
                const tool = await createHttpTool({ ...fields, body_encoding, input_schema: schema,
                                                    description: form.description || undefined,
                                                    state_url: state_url || null,
                                                    state_pointer: (state_url && state_pointer) || null });
                await sealNew("http_tool", tool.id, auth_secret);   // sealed here, never sent in clear
                setForm(EMPTY);
                setShowForm(false);
              });
            }}>
              <div className="form-row">
                <div className="field">
                  <label htmlFor="ht-name">{t("gw.http.name")}</label>
                  <input id="ht-name" required pattern="[a-z0-9][a-z0-9_.\-]{0,99}" value={form.name}
                         placeholder="crm.set_tier" onChange={(e) => setForm({ ...form, name: e.target.value })} />
                </div>
                <div className="field" style={{ maxWidth: 140 }}>
                  <label htmlFor="ht-method">{t("gw.http.method")}</label>
                  <select id="ht-method" value={form.method} onChange={(e) => setForm({ ...form, method: e.target.value as HttpMethod })}>
                    {METHODS.map((m) => <option key={m} value={m}>{m}</option>)}
                  </select>
                </div>
                {BODY_METHODS.includes(form.method) && (
                  <div className="field" style={{ maxWidth: 160 }}>
                    <label htmlFor="ht-body">{t("gw.http.body")}</label>
                    <select id="ht-body" value={form.body_encoding} title={t("gw.http.body_hint")}
                            onChange={(e) => setForm({ ...form, body_encoding: e.target.value as "json" | "form" })}>
                      <option value="json">JSON</option>
                      <option value="form">{t("gw.http.body_form")}</option>
                    </select>
                  </div>
                )}
              </div>
              <div className="field">
                <label htmlFor="ht-url">{t("gw.http.url")}</label>
                <input id="ht-url" required type="text" maxLength={500} value={form.url}
                       placeholder="https://crm.example.com/api/customers/{id}"
                       onChange={(e) => setForm({ ...form, url: e.target.value })} />
                <p className="hint-text">{t("gw.http.url_hint")}</p>
              </div>
              <div className="field">
                <label htmlFor="ht-desc">{t("gw.http.description")}</label>
                <input id="ht-desc" maxLength={4000} value={form.description}
                       onChange={(e) => setForm({ ...form, description: e.target.value })} />
              </div>
              <div className="field">
                <label htmlFor="ht-schema">{t("gw.http.schema")}</label>
                <textarea id="ht-schema" className="u-mono" rows={5} value={form.input_schema}
                          placeholder='{"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}'
                          onChange={(e) => setForm({ ...form, input_schema: e.target.value })} />
                <p className="hint-text">{t("gw.http.schema_hint")}</p>
              </div>
              <div className="form-row">
                <div className="field">
                  <label htmlFor="ht-header">{t("gw.auth_header")}</label>
                  <input id="ht-header" maxLength={100} value={form.auth_header} onChange={(e) => setForm({ ...form, auth_header: e.target.value })} />
                </div>
                <div className="field">
                  <label htmlFor="ht-secret">{t("gw.secret")}</label>
                  <input id="ht-secret" type="password" autoComplete="new-password" maxLength={4000} value={form.auth_secret}
                         placeholder={t("sealed.placeholder", "Sealed in this browser; the server never sees it")} onChange={(e) => setForm({ ...form, auth_secret: e.target.value })} />
                </div>
                <div className="field" style={{ maxWidth: 140 }}>
                  <label htmlFor="ht-timeout">{t("gw.timeout")}</label>
                  <input id="ht-timeout" type="number" min={1} max={120} value={form.timeout_seconds}
                         onChange={(e) => setForm({ ...form, timeout_seconds: Number(e.target.value) })} />
                </div>
              </div>
              <details className="u-mb-16">
                <summary>{t("gw.http.state_title")}</summary>
                <StateFields idPrefix="ht" stateUrl={form.state_url} pointer={form.state_pointer} toolUrl={form.url}
                             schema={(() => { try { return schemaOf(form.input_schema); } catch { return null; } })()}
                             onChange={(state_url, state_pointer) => setForm({ ...form, state_url, state_pointer })} />
              </details>
              <label className="u-flex u-items-center u-gap-6 u-mb-16">
                <input type="checkbox" style={{ width: "auto" }} checked={form.send_permit}
                       onChange={(e) => setForm({ ...form, send_permit: e.target.checked })} />
                {t("gw.http.send_permit")}
              </label>
              <button className="btn btn-primary" type="submit" disabled={busy === "new"}>
                {busy === "new" ? t("common.loading") : t("common.create")}
              </button>
            </Form>
          </div>
        </div>
      )}

      {error && <p className="error-text">{error}</p>}
      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>{t("gw.http.name")}</th>
              <th>{t("gw.http.endpoint")}</th>
              <th>{t("gw.status")}</th>
              <th><span className="sr-only">{t("common.actions")}</span></th>
            </tr>
          </thead>
          <tbody>
            {loading && <tr className="empty-row"><td colSpan={4}>{t("common.loading")}</td></tr>}
            {!loading && tools.length === 0 && <EmptyRow cols={4} title={t("gw.http.none")} hint={t("gw.http.none_hint")} />}
            {tools.map((h) => (
              <tr key={h.id}>
                <td>
                  <strong className="u-mono">{h.name}</strong>
                  {h.description && <div className="hint-text">{h.description.slice(0, 160)}</div>}
                </td>
                <td style={{ maxWidth: 360 }}>
                  <div className="u-mono" style={{ wordBreak: "break-all" }}>
                    <strong>{h.method}</strong> {h.url}
                    {h.body_encoding === "form" && <span className="pill pill-neutral" style={{ marginLeft: 6 }}>{t("gw.http.body_form")}</span>}
                  </div>
                  {h.send_permit && ["POST", "PUT", "PATCH"].includes(h.method) && (
                    <div className="hint-text">{t("gw.http.permit_sent")}</div>
                  )}
                  {h.state_url && (
                    <div className="hint-text u-mono" style={{ wordBreak: "break-all" }}>
                      {t("gw.http.state_read", { url: h.state_url })}{h.state_pointer ? ` ${h.state_pointer}` : ""}
                    </div>
                  )}
                  {editing?.id === h.id && (
                    <Form className="u-mt-8" onSubmit={(e) => {
                      e.preventDefault();
                      if (!stateOk(editing.stateUrl, editing.pointer, h.url, h.input_schema)) return;
                      act(h.id, async () => {
                        await updateHttpTool(h.id, { state_url: editing.stateUrl || null,
                                                     state_pointer: (editing.stateUrl && editing.pointer) || null });
                        setEditing(null);
                      });
                    }}>
                      <StateFields idPrefix={`ht-${h.id}`} stateUrl={editing.stateUrl} pointer={editing.pointer}
                                   toolUrl={h.url} schema={h.input_schema}
                                   onChange={(stateUrl, pointer) => setEditing({ id: h.id, stateUrl, pointer })} />
                      <div className="u-btn-row">
                        <button className="btn btn-primary btn-sm" type="submit" disabled={busy === h.id}>
                          {t("common.save")}
                        </button>
                        <button className="btn btn-sm" type="button" onClick={() => setEditing(null)}>
                          {t("common.cancel")}
                        </button>
                      </div>
                    </Form>
                  )}
                  <SealedCredential obj="http_tool" id={h.id} />
                </td>
                <td>
                  <span className={`pill ${h.enabled ? "pill-low" : "pill-neutral"}`}>
                    {h.enabled ? t("gw.served") : t("gw.disabled")}
                  </span>
                  <div className="hint-text u-mono" title={h.digest}>{h.digest.slice(0, 12)}</div>
                </td>
                <td className="u-nowrap">
                  <div className="u-btn-row">
                    <button className="btn btn-sm" disabled={busy === h.id}
                            onClick={() => act(h.id, () => updateHttpTool(h.id, { enabled: !h.enabled }))}>
                      {h.enabled ? t("gw.disable") : t("gw.enable")}
                    </button>
                    <button className="btn btn-sm" disabled={busy === h.id || editing?.id === h.id}
                            onClick={() => setEditing({ id: h.id, stateUrl: h.state_url || "",
                                                        pointer: h.state_pointer || "" })}>
                      {t("gw.http.state_edit")}
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
