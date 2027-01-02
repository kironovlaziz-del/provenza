// Deciding about a sighting: Block asks first, a dismissed one can be
// reopened, a local program cannot be blocked.
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DialogHost } from "@/components/Dialog";

const api = vi.hoisted(() => ({
  blockShadowSighting: vi.fn(), createShadowSighting: vi.fn(), getSightingPeople: vi.fn(), listShadowSightings: vi.fn(),
  registerShadowSighting: vi.fn(), updateShadowSighting: vi.fn(), getShadowAISummary: vi.fn(),
}));
let role = "admin";
vi.mock("@/lib/api", () => api);
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { id: 1, role } }) }));
vi.mock("@/components/ShadowSources", () => ({ ShadowSources: () => null }));
vi.mock("@/components/LogImport", () => ({ LogImport: () => null }));
vi.mock("@/components/PageHeader", () => ({ PageHeader: () => null }));
import Page from "@/app/(app)/shadow-ai/page";

const row = (id: number, tool_name: string, more = {}) => ({
  id, org_id: 1, tool_name, domain: `s${id}.example`, service: `s${id}.example`, policy: "unknown", detected_via: "domain_visit",
  status: "new", display_meta: { kind: "domain" }, seen_count: 1, created_at: "2027-01-02T09:00:00Z", ...more,
});
async function show(...rows: unknown[]) {
  api.listShadowSightings.mockResolvedValue(rows);
  render(<><DialogHost /><Page /></>);
  await waitFor(() => expect(screen.queryByText("Loading…")).toBeNull());
}
const inRow = (name: string) => within(screen.getByText(name).closest("tr")!);
const buttons = (name: string) => inRow(name).queryAllByRole("button").map((b) => b.textContent);

beforeEach(() => {
  role = "admin";
  api.getShadowAISummary.mockResolvedValue({});
  api.blockShadowSighting.mockResolvedValue({});
  api.updateShadowSighting.mockResolvedValue({});
});

describe("a sighting's decisions", () => {
  it("blocks a service only after the administrator confirmed", async () => {
    await show(row(1, "DeepSeek"), row(2, "Ollama", { policy: null, service: null, display_meta: { kind: "process" } }));
    expect(buttons("Ollama")).toEqual(["Take on", "Register", "Dismiss"]);
    fireEvent.click(inRow("DeepSeek").getByText("Block"));
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain("Block DeepSeek for everyone?");
    expect(dialog.textContent).toContain("s1.example");
    fireEvent.click(within(dialog).getByText("Cancel"));
    expect(api.blockShadowSighting).not.toHaveBeenCalled();
    fireEvent.click(inRow("DeepSeek").getByText("Block"));
    fireEvent.click(within(await screen.findByRole("dialog")).getByText("Block"));
    await waitFor(() => expect(api.blockShadowSighting).toHaveBeenCalledWith(1, true));
  });

  it("offers Unblock and Reopen among the resolved ones", async () => {
    await show(row(1, "DeepSeek", { status: "blocked", policy: "blocked" }), row(2, "Grok", { status: "dismissed" }),
      row(3, "Kimi", { status: "registered", policy: "allowed" }));
    expect(screen.queryByText("DeepSeek")).toBeNull();
    fireEvent.click(screen.getByText("Resolved"));
    expect(buttons("DeepSeek")).toEqual(["Register", "Unblock"]);
    expect(buttons("Grok")).toEqual(["Register", "Block", "Reopen"]);
    expect(buttons("Kimi")).toEqual([]);
    fireEvent.click(inRow("DeepSeek").getByText("Unblock"));
    await waitFor(() => expect(api.blockShadowSighting).toHaveBeenCalledWith(1, false));
    await waitFor(() => expect(screen.getByText("Grok")).toBeTruthy());
    fireEvent.click(inRow("Grok").getByText("Reopen"));
    await waitFor(() => expect(api.updateShadowSighting).toHaveBeenCalledWith(2, { status: "reviewing" }));
  });

  it("an approver reviews, and does not block", async () => {
    role = "approver";
    await show(row(1, "DeepSeek"));
    expect(buttons("DeepSeek")).toEqual(["Take on", "Dismiss"]);
  });

  it("says plainly when no browser told who uses it", async () => {
    await show(row(1, "DeepSeek", { people: 0, unidentified_browsers: 1 }), row(2, "Grok", { people: 2, unidentified_browsers: 3 }));
    expect(inRow("DeepSeek").getByText(/1 browser, user unknown/)).toBeTruthy();
    expect(screen.queryByText(/0 people/)).toBeNull();
    expect(inRow("Grok").getByText(/2 people/)).toBeTruthy();
    expect(inRow("Grok").getByText("+ 3 browsers, users unknown")).toBeTruthy();
  });

  it("shows why a decision was refused", async () => {
    api.updateShadowSighting.mockRejectedValue({ response: { data: { detail: "shadow_ai.unblock_first" } } });
    await show(row(1, "DeepSeek"));
    fireEvent.click(inRow("DeepSeek").getByText("Dismiss"));
    expect((await screen.findByRole("alert")).textContent).toBe("This service is blocked. Unblock it first.");
  });
});
