import React from "react";
import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import en from "../locales/en.json";
import uz from "../locales/uz.json";

vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (k: string) => k }) }));
vi.mock("next/link", () => ({ default: ({ href, children }: { href: string; children: React.ReactNode }) => <a href={href}>{children}</a> }));

import { PolicyPinHelp, pinCommand } from "../app/(app)/runtime/PolicyPin";

const SHA = "a".repeat(64);

describe("turning on a sensor's policy.pin", () => {
  it("gives the command for the host, with the manifest in force and the sensor's own key", () => {
    expect(pinCommand("https://stickstock.lol", SHA)).toBe(
      `sudo sh -c 'provenza-sensor enroll --url https://stickstock.lol --key - --policy-pin ${SHA} < /etc/provenza-sensor/key'`);
  });

  it("shows the command and where to check the hash", () => {
    render(<PolicyPinHelp url="https://stickstock.lol" manifestSha256={SHA} />);
    expect(screen.getByText(pinCommand("https://stickstock.lol", SHA))).toBeTruthy();
    expect(screen.getByText("rt.sensors.pin_check_link").closest("a")?.getAttribute("href")).toBe("/policy-hierarchy");
    expect(screen.queryByText("rt.sensors.pin_no_release")).toBeNull();
  });

  it("without a signed release, says to sign one first and gives no command", () => {
    const { container } = render(<PolicyPinHelp url="https://stickstock.lol" manifestSha256={null} />);
    expect(screen.getByText("rt.sensors.pin_no_release")).toBeTruthy();
    expect(container.textContent).not.toContain("--policy-pin");
  });

  it("has every text in both languages", () => {
    for (const lang of [en, uz]) {
      const s = lang.rt.sensors as unknown as Record<string, string>;
      for (const k of ["pin_how", "pin_what", "pin_run", "pin_check", "pin_check_link", "pin_notes", "pin_no_release"]) {
        expect(s[k]).toBeTruthy();
      }
    }
  });
});
