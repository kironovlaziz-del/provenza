"use client";

import "./welcome.css";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { useTranslation } from "react-i18next";
import { getAuthConfig } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Welcome } from "@/components/Welcome";

/**
 * /: a signed-in user goes on to the dashboard. Visitors see the welcome page
 * only on a server with a public demo (the project's own showcase); on every
 * other server, an organization's own, / is simply the way to sign in.
 */
export default function RootPage() {
  const { user, loading } = useAuth();
  const router = useRouter();
  const { t } = useTranslation();
  const [landing, setLanding] = useState<boolean | null>(null);

  useEffect(() => {
    getAuthConfig().then((c) => setLanding(!!c.demo_enabled)).catch(() => setLanding(false));
  }, []);

  useEffect(() => {
    if (loading) return;
    if (user) router.replace("/dashboard");
    else if (landing === false) router.replace("/login");
  }, [loading, user, landing, router]);

  if (loading || user || !landing) {
    return (
      <div className="loading-line" style={{ padding: 40 }}>
        {t("common.loading")}
      </div>
    );
  }
  return <Welcome />;
}
