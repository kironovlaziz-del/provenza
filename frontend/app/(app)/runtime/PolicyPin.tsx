"use client";

// Runtime -> a sensor that does not follow the signed policy: how to turn it
// on, without looking it up in sensor/README.md. Only a person with root on
// the sensor's host can: policy.pin is the trust anchor kept outside the
// server, so no console button sets it - a server that could set it could
// also take it out, or pin a manifest of its own. The page gives the command
// with the manifest of the release in force filled in, and says to compare
// that hash with Policies -> Signed policy before running it.
import React from "react";
import Link from "next/link";
import { useTranslation } from "react-i18next";

/** The command that re-enrolls a sensor with its own key, now pinned. */
export function pinCommand(url: string, manifestSha256: string): string {
  return `sudo sh -c 'provenza-sensor enroll --url ${url} --key - --policy-pin ${manifestSha256} < /etc/provenza-sensor/key'`;
}

export function PolicyPinHelp({ url, manifestSha256 }: { url: string; manifestSha256: string | null }) {
  const { t } = useTranslation();
  return (
    <details style={{ marginTop: 6, fontSize: 12 }}>
      <summary style={{ cursor: "pointer" }}>{t("rt.sensors.pin_how")}</summary>
      <div style={{ marginTop: 6, lineHeight: 1.6 }}>
        <p className="hint-text" style={{ margin: "0 0 6px" }}>{t("rt.sensors.pin_what")}</p>
        {manifestSha256 ? (
          <>
            <p style={{ margin: "0 0 4px" }}>{t("rt.sensors.pin_run")}</p>
            <code className="mono" style={{ display: "block", userSelect: "all", wordBreak: "break-all", padding: "6px 8px" }}>
              {pinCommand(url, manifestSha256)}
            </code>
            <p className="hint-text" style={{ margin: "6px 0 0" }}>
              {t("rt.sensors.pin_check")}{" "}
              <Link href="/policy-hierarchy">{t("rt.sensors.pin_check_link")}</Link>
            </p>
            <p className="hint-text" style={{ margin: "4px 0 0" }}>{t("rt.sensors.pin_notes")}</p>
          </>
        ) : (
          <p style={{ margin: 0 }}>
            {t("rt.sensors.pin_no_release")}{" "}
            <Link href="/policy-hierarchy">{t("rt.sensors.pin_check_link")}</Link>
          </p>
        )}
      </div>
    </details>
  );
}
