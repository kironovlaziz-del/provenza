// What the console offers a person who administers a team (lib/team_admin.ts).
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { canOpen, homeFor, visibleSections } from "@/lib/navigation";
import { manages, navRole, TEAM_ADMIN } from "@/lib/team_admin";

const who = vi.hoisted(() => ({ user: {} as object }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: who.user }) }));
vi.mock("@/components/PageHeader", () => ({ PageHeader: ({ title, actions }: { title: string; actions?: React.ReactNode }) => <h1>{title}{actions}</h1> }));
vi.mock("@/components/StopReceipt", () => ({ StopReceiptDetails: () => null }));
const http = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: http }));

import AgentsPage from "@/app/(app)/agents/page";
import KillSwitchPage from "@/app/(app)/kill-switch/page";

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

  it("sees the kill switch besides what a user sees, and starts with the agents", () => {
    expect(navRole(kim)).toBe(TEAM_ADMIN);
    expect(navRole({ role: "user", admin_teams: [] })).toBe("user");
    expect(navRole({ role: "approver", admin_teams: [7] })).toBe("approver");
    const hrefs = (r: string) => visibleSections(r).flatMap((s) => s.pages.map((p) => p.href));
    expect(hrefs(TEAM_ADMIN).filter((h) => !hrefs("user").includes(h))).toEqual(["/kill-switch"]);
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
