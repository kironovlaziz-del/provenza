import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import "@/lib/i18n";
import { ComplianceReport } from "@/components/ComplianceReport";
import { openFindings, startsLater, type ComplianceReportT, type RequirementResult } from "@/lib/compliance_api";
import { axeViolations } from "./axe";

const req = (over: Partial<RequirementResult>): RequirementResult => ({
  id: "x", framework: "dora", ref: "Art. 1", title: "T", scope: "org", applies: "all", attest: false, fix: null, status: "pass",
  detail: "ok", evidence: [], attestation: null, ...over,
});

const report = (over: Partial<ComplianceReportT["content"]> = {}, top: Partial<ComplianceReportT> = {}): ComplianceReportT => ({
  id: 7, created_at: "2026-12-27T10:00:00Z", sha256: "ab".repeat(32), integrity_ok: true, audit_seq: 41,
  content: {
    catalog_version: "2026.12.1", generated_at: "2026-12-27T10:00:00+00:00", frameworks: ["eu_ai_act", "dora"],
    summary: {
      eu_ai_act: { name: "EU AI Act", ref: "R", counts: { fail: 1, unverified: 1 }, applicable: 2, score: 0 },
      dora: { name: "DORA", ref: "R", counts: { fail: 1, pass: 1 }, applicable: 2, score: 50 },
    },
    requirements: [
      req({ id: "a", framework: "eu_ai_act", ref: "Art. 6", status: "fail", detail: "No owner", applies_from: "2027-12-02", annex_i_from: "2028-08-02" }),
      req({ id: "b", framework: "eu_ai_act", ref: "Art. 9", status: "unverified", detail: "Tier not confirmed" }),
      req({ id: "c", ref: "Art. 8", status: "fail", detail: "No owner" }),
      req({ id: "d", ref: "Art. 9", attestation: { id: 1, status: "met", note: null, evidence_url: null, attested_by: 3,
        attested_at: "2026-12-01T00:00:00Z", valid_until: null } }),
    ],
    organization: { id: 1, name: "Acme" }, prepared_by: { id: 3, name: "Jane Doe", role: "admin" }, people: { "3": "Jane Doe" },
    scope: { systems: [{ id: 5, name: "Groq", kind: "llm_provider", stage: "production", risk_tier: null, roles: [], owner: null }] },
    ...over,
  },
  ...top,
});

describe("the compliance report", () => {
  it("says whose it is, who made it, what it covers and how to check it", async () => {
    const { container } = render(<ComplianceReport rep={report()} />);
    expect(screen.getAllByText("Acme")).toHaveLength(1);
    expect(screen.getByText(/Jane Doe, /)).toBeTruthy();
    expect(screen.getByText("ab".repeat(32))).toBeTruthy();
    expect(screen.getByText(/provenza-verify\.html/)).toBeTruthy();
    const row = screen.getByText("Groq").closest("tr")!;
    expect(within(row).getByText("not confirmed")).toBeTruthy();
    expect(screen.getByText(/by Jane Doe on/)).toBeTruthy();
    expect(screen.getByText(/Applies from December 2, 2027/)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(await axeViolations(container)).toEqual([]);
  });

  it("an altered report says so first", () => {
    render(<ComplianceReport rep={report({}, { integrity_ok: false })} />);
    expect(screen.getByRole("alert").textContent).toMatch(/altered/);
  });

  it("a report made before names and scope were in it still opens", () => {
    render(<ComplianceReport rep={report({ organization: undefined, prepared_by: undefined, scope: undefined, people: undefined }, { audit_seq: null })} />);
    expect(screen.getByText(/by #3 on/)).toBeTruthy();
  });

  it("names each open thing once, worst first", () => {
    const f = openFindings(report().content);
    expect(f.map((x) => [x.status, x.detail, x.refs.length])).toEqual([["fail", "No owner", 2], ["unverified", "Tier not confirmed", 1]]);
  });

  it("names the AI system something is open for", () => {
    const row = { system_id: 1, evidence: [], attestation: null };
    const f = openFindings({ requirements: [req({ status: "fail", detail: "1 of 2 applicable systems meet it", systems: [
      { ...row, system: "Hiring", status: "fail", detail: "No impact assessment" }, { ...row, system: "Chat", status: "pass", detail: "ok" }] })] });
    expect(f.map((x) => x.detail)).toEqual(["Hiring: No impact assessment"]);
  });

  it("knows what does not apply yet", () => {
    expect(startsLater({ applies_from: "2027-12-02" }, "2026-12-27T10:00:00Z")).toBe(true);
    expect(startsLater({ applies_from: "2027-12-02" }, "2027-12-02T00:00:00Z")).toBe(false);
    expect(startsLater({ applies_from: null }, "2026-12-27T10:00:00Z")).toBe(false);
  });
});
