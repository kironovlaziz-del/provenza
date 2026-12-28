// The list says who answers for an agent and what it did lately; the agent's
// page opens on that, and keeps rights, keys and the full record on tabs.
import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { expectAccessible } from "./axe";

let search = "";
const replace = vi.fn((url: string) => { search = url.split("?")[1] ?? ""; });
vi.mock("next/navigation", () => ({ useParams: () => ({ id: "7" }), usePathname: () => "/agents/7",
  useSearchParams: () => new URLSearchParams(search), useRouter: () => ({ replace }) }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { id: 1, role: "admin" } }) }));

vi.mock("@/components/AgentAssignment", () => ({ AgentAssignment: () => null }));
vi.mock("@/components/AgentNetwork", () => ({ AgentNetwork: () => null }));
vi.mock("@/components/AgentTask", () => ({ AgentTask: () => null }));
vi.mock("@/components/AgentAccountability", () => ({ AgentAccountability: () => null }));
const http = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn(), post: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: http }));

const agent = (id: number, over: object = {}) => ({ id, org_id: 1, name: `bot-${id}`, description: null, agent_type: "custom", status: "active",
  capabilities: [], allowed_tools: ["a.one", "b.two", "c.three", "d.four"], allowed_models: [], max_delegation_depth: 3, team_id: null, role_id: null,
  owner_team: null, created_at: "2026-12-01T00:00:00Z", owner_name: "Ann Lee", last_active_at: new Date().toISOString(),
  actions_7d: 12, denied_7d: 2, waiting: 1, ...over });
const action = (id: number, verdict: string) => ({ id, org_id: 1, agent_id: 7, tool_name: "crm.read", policy_check_result: verdict, reason: null, created_at: "2026-12-28T10:00:00Z" });

import AgentsPage from "@/app/(app)/agents/page";
import AgentDetailPage from "@/app/(app)/agents/[id]/page";

const calls = () => http.get.mock.calls.filter(([url]) => url === "/agents/actions/").map(([, o]) => o.params);

beforeEach(() => {
  search = "";
  vi.clearAllMocks();
  http.get.mockImplementation(async (url: string, o?: { params?: { skip?: number } }) => ({ data:
    url === "/agents/" ? { items: [agent(7), agent(8, { owner_name: null, last_active_at: null, denied_7d: 0, waiting: 0, status: "suspended" })], total: 2 }
      : url === "/agents/7" ? agent(7)
        : url === "/agents/actions/" ? { items: [action(o?.params?.skip ? 1 : 2, "denied")], total: 2 }
          : url.includes("signing-keys") || url.includes("revocations") ? [] : url === "/agents/gateway-tools" ? { tools: [] } : {} }));
});

describe("the list of agents", () => {
  it("names the owner, the last activity and what was denied, and counts the tools it does not list", async () => {
    const { container } = render(<AgentsPage />);
    expect(await screen.findByText("Ann Lee")).toBeTruthy();
    expect(screen.getByText("never")).toBeTruthy();
    expect(screen.getByRole("link", { name: "2" }).getAttribute("href")).toBe("/agents/7?tab=activity&result=denied");
    expect(screen.getAllByText("+1")).toHaveLength(2);
    await expectAccessible(container);
  });

  it("finds an agent by its owner and by its status", async () => {
    render(<AgentsPage />);
    await screen.findByText("bot-8");
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "ann" } });
    expect(screen.queryByText("bot-8")).toBeNull();
    fireEvent.change(screen.getByRole("combobox"), { target: { value: "suspended" } });
    expect(screen.getByText("No agent matches.")).toBeTruthy();
    fireEvent.change(screen.getByRole("searchbox"), { target: { value: "" } });
    expect(screen.getByText("bot-8")).toBeTruthy();
  });
});

describe("an agent's page", () => {
  it("opens on what the agent did, with the way back to the list", async () => {
    const { container } = render(<AgentDetailPage />);
    expect(await screen.findByText("Recent actions")).toBeTruthy();
    expect(screen.getByText("Ann Lee")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Agents" }).getAttribute("href")).toBe("/agents");
    expect(screen.queryByText("Signing key history")).toBeNull();
    await expectAccessible(container);
  });

  it.each([["access", "Allowed tools"], ["identity", "Signing key history"], ["activity", "All verdicts"]])("has a %s tab", async (tab, text) => {
    search = `tab=${tab}`;
    render(<AgentDetailPage />);
    expect(await screen.findByText(text)).toBeTruthy();
    expect(screen.queryByText("Recent actions")).toBeNull();
  });

  it("opens the activity narrowed by the address, and loads older actions once each", async () => {
    search = "tab=activity&result=denied";
    render(<AgentDetailPage />);
    await screen.findByRole("link", { name: "#2" });
    expect(calls().at(-1)).toMatchObject({ agent_id: 7, result: "denied", skip: 0 });
    fireEvent.click(screen.getByRole("button", { name: "Load older" }));
    await screen.findByRole("link", { name: "#1" });
    expect(screen.queryByRole("button", { name: "Load older" })).toBeNull();
    fireEvent.change(screen.getByRole("combobox", { name: "Verdict" }), { target: { value: "" } });
    await waitFor(() => expect(calls().at(-1)?.result).toBeUndefined());
  });

  it("ignores a verdict it does not know", async () => {
    search = "tab=activity&result=whatever";
    render(<AgentDetailPage />);
    await screen.findByRole("link", { name: "#2" });
    expect(calls().at(-1)?.result).toBeUndefined();
  });
});
