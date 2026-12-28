"use client";

import React, { Suspense, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { PageHeader } from "@/components/PageHeader";
import { Tabs, useTab } from "@/components/Tabs";
import { Form } from "@/components/Form";
import { StatusPill } from "@/components/Pill";
import { confirmDialog } from "@/components/Dialog";
import { MfaPolicyPanel } from "@/components/profile/MfaPolicyPanel";
import { ScimPanel } from "@/components/profile/ScimPanel";
import { SsoPanel } from "@/components/profile/SsoPanel";
import { useAuth } from "@/lib/auth";
import { errorMessage } from "@/lib/errors";
import {
  inviteUser,
  listUsers,
  updateUserRole,
  updateUserStatus,
  resetUserMfa,
} from "@/lib/api";
import { OVERSIGHT_ROLES, type User, type UserRole } from "@/lib/types";

const ROLES: UserRole[] = ["admin", "approver", "user", "auditor", "compliance"];

function UsersInner() {
  const { t, i18n } = useTranslation();
  const { user: me } = useAuth();
  // who has an account; how they sign in (two-factor, single sign-on, provisioning)
  const [tab, setTab] = useTab(["people", "signin"]);
  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [showForm, setShowForm] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("user");
  const [submitting, setSubmitting] = useState(false);

  function refresh() {
    setLoading(true);
    listUsers()
      .then(setUsers)
      .catch(() => setUsers([]))
      .finally(() => setLoading(false));
  }

  useEffect(refresh, []);

  async function handleInvite(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await inviteUser({ name, email, password, role });
      setName("");
      setEmail("");
      setPassword("");
      setRole("user");
      setShowForm(false);
      refresh();
    } catch (err: unknown) {
      const detail =
        (err as { response?: { data?: { detail?: string } } })?.response?.data
          ?.detail;
      setError(detail || t("users.failed"));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRoleChange(id: number, next: UserRole) {
    setBusyId(id);
    setActionError(null);
    try {
      await updateUserRole(id, next);
      refresh();
    } catch (err: unknown) {
      setActionError(errorMessage(err, t, t("users.failed")));
    } finally {
      setBusyId(null);
    }
  }

  async function handleStatusToggle(u: User) {
    if (u.status === "active" && !(await confirmDialog(t("users.confirm_offboard", { name: u.name }), { danger: true }))) return;
    setBusyId(u.id);
    setActionError(null);
    try {
      await updateUserStatus(u.id, u.status === "active" ? "disabled" : "active");
      refresh();
    } catch (err: unknown) {
      setActionError(errorMessage(err, t, t("users.failed")));
    } finally {
      setBusyId(null);
    }
  }

  // the oversight roles see the list; only an admin changes it
  const canEdit = me?.role === "admin";
  if (me && !canEdit && !OVERSIGHT_ROLES.includes(me.role)) {
    return (
      <>
        <PageHeader title={t("users.title")} />
        <div className="content">
          <p className="hint-text">{t("users.admin_only")}</p>
        </div>
      </>
    );
  }

  return (
    <>
      <PageHeader
        title={t("users.title")}
        actions={canEdit && tab === "people" ? (
          <button
            className="btn btn-primary btn-sm"
            onClick={() => setShowForm((s) => !s)}
          >
            {showForm ? t("users.cancel") : t("users.invite")}
          </button>
        ) : undefined}
      />
      <div className="content">
        {canEdit && (
          <Tabs current={tab} onChange={setTab} tabs={[
            { key: "people", label: t("users.tab_people") },
            { key: "signin", label: t("users.tab_signin") },
          ]} />
        )}
        {canEdit && tab === "signin" ? (
          <>
            <MfaPolicyPanel />
            <SsoPanel />
            <ScimPanel />
          </>
        ) : (<>
        <p className="hint-text">{t("roles.hint")}</p>
        {canEdit && showForm && (
          <div className="panel" style={{ marginBottom: 20 }}>
            <div className="panel-header">
              <h2>{t("users.form_title")}</h2>
            </div>
            <div className="panel-body">
              <Form onSubmit={handleInvite}>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="name">{t("users.name")}</label>
                    <input
                      id="name"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder={t("users.name_placeholder")}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="email">{t("users.email")}</label>
                    <input
                      id="email"
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="you@company.com"
                    />
                  </div>
                </div>
                <div className="form-row">
                  <div className="field">
                    <label htmlFor="password">{t("users.password")}</label>
                    <input
                      id="password"
                      type="text"
                      required
                      minLength={8}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={t("users.password_hint")}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="role">{t("users.role")}</label>
                    <select
                      id="role"
                      value={role}
                      onChange={(e) => setRole(e.target.value as UserRole)}
                    >
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {t(`users.roles.${r}`)}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                {error && <p className="error-text">{error}</p>}
                <button className="btn btn-primary" type="submit" disabled={submitting}>
                  {submitting ? t("users.submitting") : t("users.submit")}
                </button>
              </Form>
            </div>
          </div>
        )}

        {actionError && <p className="error-text u-mb-16">{actionError}</p>}
        <div className="panel" style={{ overflow: "hidden" }}>
          <div className="panel-header">
            <h2>{t("users.title")} <span className="tab-badge">{users.length}</span></h2>
          </div>
          <div style={{ overflowX: "auto", width: "100%" }}>
            <table style={{ minWidth: 680, width: "100%" }}>
              <thead>
                <tr>
                  <th style={{ width: 60 }}>{t("users.col_id")}</th>
                  <th>{t("users.col_name")}</th>
                  <th>{t("users.col_email")}</th>
                  <th style={{ width: 150 }}>{t("users.col_role")}</th>
                  <th style={{ width: 100 }}>{t("users.col_status")}</th>
                  <th style={{ width: 80 }}>{t("users.col_mfa")}</th>
                  <th style={{ width: 180 }}>{t("users.col_created")}</th>
                  <th style={{ width: 120, textAlign: "right" }}>
                    {t("users.col_actions")}
                  </th>
                </tr>
              </thead>
              <tbody>
                {loading && (
                  <tr className="empty-row">
                    <td colSpan={8}>{t("users.loading")}</td>
                  </tr>
                )}
                {!loading && users.length === 0 && (
                  <tr className="empty-row">
                    <td colSpan={8}>{t("users.empty")}</td>
                  </tr>
                )}
                {users.map((u) => {
                  const isMe = me?.id === u.id;
                  return (
                    <tr key={u.id}>
                      <td className="mono" style={{ whiteSpace: "nowrap" }}>
                        #{u.id}
                      </td>
                      <td>
                        <span style={{ fontWeight: 500 }}>{u.name}</span>
                        {isMe && (
                          <span
                            className="pill pill-accent"
                            style={{ marginLeft: 8 }}
                          >
                            {t("users.you")}
                          </span>
                        )}
                      </td>
                      <td className="mono" style={{ fontSize: 13 }}>
                        {u.email}
                      </td>
                      <td>
                        <select
                          value={u.role}
                          disabled={!canEdit || busyId === u.id}
                          onChange={(e) =>
                            handleRoleChange(u.id, e.target.value as UserRole)
                          }
                          style={{ width: "100%", minWidth: 110 }}
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {t(`users.roles.${r}`)}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td>
                        <StatusPill status={u.status} />
                        {u.scim_managed && <span className="pill pill-neutral" style={{ marginLeft: 4 }} title={t("scim.managed_hint")}>IdP</span>}
                      </td>
                      <td>
                        <span className={`pill ${u.totp_enabled ? "pill-low" : "pill-neutral"}`}>
                          {u.totp_enabled ? t("mfa.on") : t("mfa.off")}
                        </span>
                      </td>
                      <td className="mono" style={{ whiteSpace: "nowrap", fontSize: 12 }}>
                        {new Date(u.created_at).toLocaleString(i18n.language)}
                      </td>
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                        {canEdit && u.totp_enabled && !isMe && (
                          <button className="btn btn-sm" style={{ marginRight: 6 }} disabled={busyId === u.id}
                            onClick={async () => {
                              if (!(await confirmDialog(t("mfa.reset_confirm", { name: u.name }), { danger: true }))) return;
                              setBusyId(u.id);
                              try {
                                await resetUserMfa(u.id);
                                refresh();
                              } finally {
                                setBusyId(null);
                              }
                            }}>
                            {t("mfa.reset")}
                          </button>
                        )}
                        {canEdit && !isMe && (
                          <button
                            className="btn btn-sm"
                            disabled={busyId === u.id}
                            onClick={() => handleStatusToggle(u)}
                            style={{
                              padding: "4px 10px",
                              fontSize: 12,
                            }}
                          >
                            {u.status === "active"
                              ? t("users.deactivate")
                              : t("users.activate")}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
        </>)}
      </div>
    </>
  );
}

export default function UsersPage() {
  return (
    <Suspense>
      <UsersInner />
    </Suspense>
  );
}
