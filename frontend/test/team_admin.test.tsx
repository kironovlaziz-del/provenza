// What the console offers a person who administers a team (lib/team_admin.ts).
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { canOpen, homeFor, visibleSections } from "@/lib/navigation";
import { errorMessage } from "@/lib/errors";
import i18n from "@/lib/i18n";
import { manages, navRole, TEAM_ADMIN } from "@/lib/team_admin";

const who = vi.hoisted(() => ({ user: {} as object }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: who.user }) }));
vi.mock("@/components/PageHeader", () => ({ PageHeader: ({ title, actions }: { title: string; actions?: React.ReactNode }) => <h1>{title}{actions}</h1> }));
vi.mock("@/components/StopReceipt", () => ({ StopReceiptDetails: () => null }));
vi.mock("next/navigation", async (orig) => ({ ...(await orig<object>()), useRouter: () => ({ replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(), usePathname: () => "/x" }));
const http = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: http }));

import AgentsPage from "@/app/(app)/agents/page";
import InboxPage from "@/app/(app)/inbox/page";
import IncidentsPage from "@/app/(app)/incidents/page";
import KillSwitchPage from "@/app/(app)/kill-switch/page";
import PolicyHierarchyPage from "@/app/(app)/policy-hierarchy/page";

const kim = { id: 3, role: "user" as const, admin_teams: [7] };
const agent = (id: number, name: string, team_id: number | null) => ({ id, name, team_id, status: "active", allowed_tools: [], max_delegation_depth: 1 });
const agents = [agent(1, "billing-bot", 7), agent(2, "support-bot", 8), agent(3, "loose-bot", null)];
const stop = (id: number, scope: string, agent_id: number | null, team_id: number | null) => ({ id, scope, agent_id, team_id, target_name: `stop-${id}`,
  reason: "r", active: true, agents: [], chains: [], team_ids: [], created_at: "2026-12-27T10:00:00Z", created_by: 9, created_by_email: "a@b.c",
  lifted_at: null, lifted_by: null, lifted_by_email: null, lift_reason: null, lift_result: null, lift_proof: null });
const stops = [stop(1, "agent", 1, null), stop(2, "team", null, 7), stop(3, "team", null, 6), stop(4, "all_agents", null, null)];

beforeEach(() => {
  who.user = kim;
  http.get.mockReset().mockImplementation(async (url: string) => ({ data:
    url === "/kill-switch" ? { traffic_stopped: false, all_agents_stopped: false, active: stops, agents: {} }
      : url === "/kill-switch/events" ? [] : url.startsWith("/teams") ? [{ id: 7, name: "payments", parent_id: null, agents: 1 }, { id: 8, name: "support", parent_id: null, agents: 1 }]
        : url.startsWith("/agents") ? { items: agents, total: 3 } : {} }));
});
afterEach(cleanup);

describe("a team administrator", () => {
  it("manages what belongs to the team", () => {
    expect([7, 8, null, undefined].map((t) => manages(kim, t))).toEqual([true, false, false, false]);
    expect(manages({ role: "admin" }, null)).toBe(true);
    expect(manages({ role: "user" }, 7)).toBe(false);
  });

  it("sees a few pages besides what a user sees, and starts with the agents", () => {
    expect(navRole(kim)).toBe(TEAM_ADMIN);
    expect(navRole({ role: "user", admin_teams: [] })).toBe("user");
    expect(navRole({ role: "approver", admin_teams: [7] })).toBe("approver");
    const hrefs = (r: string) => visibleSections(r).flatMap((s) => s.pages.map((p) => p.href));
    expect(hrefs(TEAM_ADMIN).filter((h) => !hrefs("user").includes(h)))
      .toEqual(["/inbox", "/approvals", "/incidents", "/policy-hierarchy", "/kill-switch"]);
    expect(canOpen("/audit", TEAM_ADMIN)).toBe(false);
    expect(homeFor(TEAM_ADMIN)).toBe("/agents");
  });

  it("starts with the agents of the team, and can stop only those", async () => {
    render(<AgentsPage />);
    expect(await screen.findByText("billing-bot")).toBeTruthy();
    expect(screen.queryByText("support-bot")).toBeNull();
    screen.getByRole("checkbox").click();
    expect(await screen.findByText("support-bot")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Kill" })).toHaveLength(1);
    expect(screen.getByRole("link", { name: "Connect an agent" })).toBeTruthy();
  });

  it("is offered its own agents and teams to stop, and the lift of their stops", async () => {
    render(<KillSwitchPage />);
    await screen.findByText("stop-1");
    expect(await screen.findAllByRole("button", { name: "Lift" })).toHaveLength(2);
    expect(screen.getAllByRole("radio")).toHaveLength(2);
    screen.getAllByRole("radio")[0].click();
    const options = (await screen.findByLabelText("Agent")).querySelectorAll("option");
    expect([...options].map((o) => o.textContent)).toEqual(["Choose an agent", "billing-bot"]);
  });
});

describe("what a team administrator decides", () => {
  const layer = (by_team: boolean) => ({ scope: "team", by_team, team_id: 7, agent_id: null, yaml: "", revision: 1,
    document: { tools: { deny: [by_team ? "mail.send" : "shell.*"] } }, updated_at: null, updated_by: null });

  beforeEach(() => {
    const was = http.get.getMockImplementation()!;
    http.put.mockReset().mockResolvedValue({ data: layer(true) });
    http.post.mockReset().mockResolvedValue({ data: { ok: true, levels: [], effective: { fields: {}, ignored: [] } } });
    http.get.mockImplementation(async (url: string, o?: { params?: Record<string, unknown> }) =>
      url === "/policy-layers/overview" ? { data: { org: { rules: 1, revision: 1 }, agents: [],
        teams: [{ id: 6, name: "above", parent_id: 5, rules: 1, own_rules: 0 }, { id: 7, name: "payments", parent_id: 6, rules: 1, own_rules: 1 }] } }
        : url === "/policy-layers" ? { data: layer(!!o?.params?.by_team) }
          : url === "/agents/approvals/pending" ? { data: [] }
            : url === "/agents/incidents/types" ? { data: [{ incident_type: "chain_break", total: 9, unresolved: 9 }] }
              : url === "/agents/incidents/" ? { data: { total: 1, items: [{ id: 5, agent_id: 1, chain_id: null, incident_type: "chain_break",
                severity: "low", details: {}, resolved: false, created_at: "2026-12-27T10:00:00Z" }] } }
                : was(url));
  });

  it("writes the team's own rules and only reads the administrators'", async () => {
    render(<PolicyHierarchyPage />);
    const deny = await screen.findByDisplayValue("mail.send") as HTMLInputElement;
    expect(deny.disabled).toBe(false);
    fireEvent.change(deny, { target: { value: "mail.*" } });
    fireEvent.click(screen.getByText("Save"));
    await waitFor(() => expect(http.put).toHaveBeenCalledWith("/policy-layers", {
      scope: "team", target_id: 7, revision: 1, by_team: true, document: { tools: { deny: ["mail.*"] } } }));
    fireEvent.click(await screen.findByRole("button", { name: "Administrators' rules" }));
    expect((await screen.findByDisplayValue("shell.*") as HTMLInputElement).disabled).toBe(true);
    expect(screen.queryByText("Save")).toBeNull();
    expect(screen.queryByText("Rule packs")).toBeNull();
    // the organization's: read, and with no rules of a team
    fireEvent.click(screen.getByRole("button", { name: /^Organization/ }));
    await waitFor(() => expect(screen.queryByRole("group", { name: "Whose rules" })).toBeNull());
    expect(screen.queryByText("Save")).toBeNull();
  });

  it("an administrator is told of a team's own rules only where there are some", async () => {
    who.user = { id: 1, role: "admin", admin_teams: [] };
    render(<PolicyHierarchyPage />);
    fireEvent.click(await screen.findByRole("button", { name: /above/ }));
    await screen.findByDisplayValue("shell.*");
    expect(screen.queryByRole("group", { name: "Whose rules" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /payments/ }));
    fireEvent.click(await screen.findByRole("button", { name: "The team's own rules" }));
    expect((await screen.findByDisplayValue("mail.send") as HTMLInputElement).disabled).toBe(false);
  });

  it("finds held calls and incidents of its agents in the inbox, and nothing of the organization", async () => {
    render(<InboxPage />);
    await waitFor(() => expect(http.get).toHaveBeenCalledWith("/agents/incidents/", { params: { unresolved_only: true, my_teams: true, limit: 50 } }));
    expect(http.get).toHaveBeenCalledWith("/agents/approvals/pending");
    const asked = http.get.mock.calls.map((c) => c[0] as string);
    expect(asked.filter((u) => /^\/(incidents|shadow|dashboard|endpoints|discover)/.test(u))).toEqual([]);
  });

  it("closes an incident of its agents, without the organization's counts", async () => {
    render(<IncidentsPage />);
    expect(await screen.findByRole("button", { name: "Resolve" })).toBeTruthy();
    expect(screen.queryByRole("tab")).toBeNull();
    expect(screen.queryByText(/\(9\)/)).toBeNull();
  });
});

describe("a passkey window that was closed", () => {
  it("is said in words", () => {
    const say = (e: unknown) => errorMessage(e, i18n.t.bind(i18n) as never, "That did not work.");
    expect(say(new DOMException("x", "NotAllowedError"))).toMatch(/^The passkey was not confirmed/);
    expect(say(new Error("passkey.cancelled"))).toMatch(/^The passkey was not confirmed/);
    expect(say(new Error("boom"))).toBe("That did not work.");
    expect(say({ name: "NotAllowedError", response: { data: { detail: "passkey.unknown" } } })).toBe("This passkey is not one of yours.");
  });
});
