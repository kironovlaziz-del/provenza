"use client";

// The frame of the sign-in and registration pages: the logo, the card with
// the form, and under it the language and the browser extension.

import React, { useEffect } from "react";
import { applyTheme, loadTheme } from "@/lib/theme";
import { ExtensionBanner } from "./ExtensionBanner";
import { LanguageSwitcher } from "./LanguageSwitcher";
import { Logo } from "./Logo";

export function AuthShell({ children }: { children: React.ReactNode }) {
  // the theme chosen in the console on this browser
  useEffect(() => { applyTheme(loadTheme()); }, []);
  return (
    <main className="auth-shell">
      <div className="auth-column">
        <div className="auth-logo"><Logo size="lg" center /></div>
        <div className="auth-card">{children}</div>
        <div className="auth-foot">
          <ExtensionBanner />
          <LanguageSwitcher variant="light" />
        </div>
      </div>
    </main>
  );
}
