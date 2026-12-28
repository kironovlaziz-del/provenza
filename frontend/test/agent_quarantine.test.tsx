// A quarantined agent's page says so in its own colour and leads to where the
// quarantine is released (the Behavior Monitor); other states show no such note.
import React from "react";
import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { expectAccessible } from "./axe";

let status = "quarantined";
vi.mock("next/navigation", () => ({ useParams: () => ({ id: "7" }), usePathname: () => "/agents/7",
  useSearchParams: () => new URLSearchParams(), useRouter: () => ({ replace: vi.fn() }) }));
vi.mock("next/link", () => ({ default: ({ href, children }: { href: string; children: React.ReactNode }) => <a href={href}>{children}</a> }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { role: "admin" } }) }));
vi.mock("@/lib/agent_api", () => ({
  getAgent: async () => ({ id: 7, name: "billing", description: null, agent_type: "custom", status, public_key: null,
    pq_public_key: null, capabilities: [], allowed_tools: [], allowed_models: [], max_delegation_depth: 1,
    role_id: null, team_id: null, created_at: "2026-12-01T00:00:00Z" }),
  pageAgentActions: async () => ({ items: [], total: 0 }), listSigningKeys: async () => [], listKeyRevocations: async () => [],
  listGatewayTools: async () => [], updateAgent: vi.fn(), downloadAgentManifest: vi.fn(),
  revokeSigningKey: vi.fn(), setSigningKey: vi.fn(),
}));
vi.mock("@/lib/agent_identity_api", () => ({ getIdentityOverview: async () => ({ agents: [], settings: {} }) }));
vi.mock("@/lib/enrollment_api", () => ({ issueEnrollment: vi.fn() }));
vi.mock("@/components/EnrollPanel", () => ({ EnrollPanel: () => null }));
vi.mock("@/components/AgentAssignment", () => ({ AgentAssignment: () => null }));
vi.mock("@/components/AgentAttestation", () => ({ AgentAttestation: () => null }));
vi.mock("@/components/AgentTask", () => ({ AgentTask: () => null }));
vi.mock("@/components/AgentNetwork", () => ({ AgentNetwork: () => null }));
vi.mock("@/components/Dialog", () => ({ confirmDialog: vi.fn(), promptDialog: vi.fn() }));

import AgentDetailPage from "@/app/(app)/agents/[id]/page";

describe("a quarantined agent's page", () => {
  it("says it is quarantined and links to its release", async () => {
    status = "quarantined";
    const { container } = render(<AgentDetailPage />);
    const pill = await screen.findByText("Quarantined");
    expect(pill.className).toContain("pill-high");
    const link = screen.getByRole("link", { name: "See why and release it in the Behavior Monitor" });
    expect(link.getAttribute("href")).toBe("/agent-behavior");
    expect(screen.getByText(/every action it attempts is refused/)).toBeTruthy();
    await expectAccessible(container);
  });

  it("shows no such note for an active agent", async () => {
    status = "active";
    render(<AgentDetailPage />);
    expect((await screen.findByText("Active")).className).toContain("pill-low");
    expect(screen.queryByRole("link", { name: /release it in the Behavior Monitor/ })).toBeNull();
  });
});
