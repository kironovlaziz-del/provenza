"use client";

import React from "react";
import { useTranslation } from "react-i18next";
import { Icon } from "./Icon";

/** The browser extension, under the sign-in form: one line, details on request. */
export function ExtensionBanner() {
  const { t } = useTranslation();
  return (
    <details className="ext-banner">
      <summary><Icon name="shield" size={16} /> {t("extension_banner.title")}</summary>
      <p>{t("extension_banner.desc")}</p>
      <p><b>{t("extension_banner.install_guide")}</b></p>
      <div>{t("extension_banner.step1")}</div>
      <div>{t("extension_banner.step2")}</div>
      <div>{t("extension_banner.step3")}</div>
      <div>{t("extension_banner.step4")}</div>
    </details>
  );
}
