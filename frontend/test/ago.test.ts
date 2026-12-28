import { describe, expect, it } from "vitest";
import { ago } from "@/lib/endpoints_api";

const before = (seconds: number) => new Date(Date.now() - seconds * 1000).toISOString();

describe("how long ago", () => {
  it.each([[0, "hozir"], [40, "40 soniya oldin"], [780, "13 daqiqa oldin"], [7200, "2 soat oldin"], [3 * 86400, "3 kun oldin"]])(
    "says it in Uzbek, %i seconds", (s, text) => { expect(ago(before(s), "uz")).toBe(text); });
  it("says it in English", () => {
    expect(ago(before(780), "en")).toBe("13 minutes ago");
    expect(ago(before(86400), "en")).toBe("yesterday");
  });
});
