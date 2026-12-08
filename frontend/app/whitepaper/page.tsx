"use client";

import "../welcome.css";
import "./whitepaper.css";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { useTranslation } from "react-i18next";
import { getAuthConfig } from "@/lib/api";
import { WhitePaper } from "@/components/WhitePaper";

/**
 * /whitepaper: the project's white paper, shown like the welcome page only on
 * a server with a public demo (the project's own showcase). Every other
 * server, an organization's own, sends a visitor to sign in.
 */
export default function WhitePaperPage() {
  const router = useRouter();
  const { t } = useTranslation();
  const [shown, setShown] = useState<boolean | null>(null);

  useEffect(() => {
    getAuthConfig().then((c) => setShown(!!c.demo_enabled)).catch(() => setShown(false));
  }, []);

  useEffect(() => {
    if (shown === false) router.replace("/login");
  }, [shown, router]);

  if (!shown) {
    return (
      <div className="loading-line" style={{ padding: 40 }}>
        {t("common.loading")}
      </div>
    );
  }
  return <WhitePaper />;
}
