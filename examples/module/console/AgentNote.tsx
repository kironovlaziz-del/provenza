"use client";

import React, { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { errorMessage } from "@/lib/errors";

export function AgentNote({ agentId }: { agentId: number }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const url = `/modules/example/notes/${agentId}`;

  useEffect(() => {
    api.get<{ text: string }>(url).then(({ data }) => setText(data.text), (e) => setError(errorMessage(e, t, t("example.failed"))));
  }, [url, t]);

  const save = () => api.put(url, { text }).then(() => setError(null), (e) => setError(errorMessage(e, t, t("example.failed"))));
  return (
    <section className="panel ag-section">
      <div className="panel-header"><h2>{t("example.title")}</h2></div>
      <div className="panel-body ag-stack">
        <textarea aria-label={t("example.title")} rows={3} maxLength={2000} value={text} readOnly={user?.role !== "admin"}
          onChange={(e) => setText(e.target.value)} />
        {error && <p className="error-text" role="alert">{error}</p>}
        {user?.role === "admin" && <div><button type="button" className="btn btn-sm btn-primary" onClick={save}>{t("example.save")}</button></div>}
      </div>
    </section>
  );
}
