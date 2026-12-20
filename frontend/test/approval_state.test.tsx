import React from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import en from "../locales/en.json";
import uz from "../locales/uz.json";

vi.mock("react-i18next", () => ({ useTranslation: () => ({ t: (k: string) => k }) }));
vi.mock("next/link", () => ({ default: ({ href, children }: { href: string; children: React.ReactNode }) => <a href={href}>{children}</a> }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ session: { certified: true } }) }));
vi.mock("@/components/Dialog", () => ({ promptDialog: vi.fn() }));

const api = vi.hoisted(() => ({
  listPendingApprovals: vi.fn(),
  getReviewPacket: vi.fn(),
  approveReviewed: vi.fn(),
  denyReviewed: vi.fn(),
  approvalError: (_e: unknown, fallback: string) => fallback,
}));
vi.mock("@/lib/approvals_api", () => api);

import { AgentActionApprovals } from "../components/approvals/AgentActionApprovals";
import { expectAccessible } from "./axe";

const INPUT_SHA = "1".repeat(64);
const STATE_SHA = "2".repeat(64);

function packet(state: unknown) {
  return {
    action: { id: 7, agent_id: 3, chain_id: null, action_type: "tool_call", tool_name: "invoices.pay",
              input: { invoice: "INV-7", amount: 120 }, status: "pending_approval", reason: "held", created_at: "" },
    state,
    verified: { input_sha256: INPUT_SHA, signature: { present: true, valid: true, covers_these_arguments: true },
                check_id: 1, policy: { id: 1, name: "hold-pay" },
                agent: { id: 3, name: "billing", status: "active", owner_user_id: null, owner_team: null, allowed_tools: [] },
                chain: null, inventory: { system_id: null, risk_tier: null, risk_confirmed: false },
                recent_7d: { actions: 1, denied: 0, denial_rate: 0 } },
    unverified_statements: [],
    decision: null,
    reviewer: { can_decide: true, blocked_reason: null, self_approval: false, requires_typed_confirmation: false,
                confirmation_text: "invoices.pay", flags: [], expires_at: new Date(Date.now() + 3_600_000).toISOString(),
                session_certified: true },
  };
}

async function openReview() {
  const { container } = render(<AgentActionApprovals />);
  fireEvent.click(await screen.findByText("invoices.pay"));
  return container;
}

describe("approval vs state on the approval card", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.listPendingApprovals.mockResolvedValue([{ id: 7, agent_id: 3, agent_name: "billing", chain_id: null,
      tool_name: "invoices.pay", reason: null, created_at: "", expires_at: new Date(Date.now() + 3_600_000).toISOString() }]);
    api.approveReviewed.mockResolvedValue({});
  });

  it("shows the state and approves the call in exactly that state", async () => {
    api.getReviewPacket.mockResolvedValue(packet({ sha256: STATE_SHA, by: "agent", values: { invoice_status: "open" } }));
    const card = await openReview();
    expect((await screen.findByTestId("approval-state")).textContent).toContain("\"invoice_status\": \"open\"");
    await expectAccessible(card);
    expect(screen.getByText(STATE_SHA)).toBeTruthy();
    expect(screen.getByText("agent_approvals.state_hint")).toBeTruthy();
    fireEvent.click(screen.getByText("agent_approvals.approve"));
    await waitFor(() => expect(api.approveReviewed).toHaveBeenCalledWith(7, INPUT_SHA, "", STATE_SHA));
  });

  it("a call without a state is approved as before", async () => {
    api.getReviewPacket.mockResolvedValue(packet(null));
    await openReview();
    await screen.findByText(INPUT_SHA);
    expect(screen.queryByTestId("approval-state")).toBeNull();
    fireEvent.click(screen.getByText("agent_approvals.approve"));
    await waitFor(() => expect(api.approveReviewed).toHaveBeenCalledWith(7, INPUT_SHA, "", null));
  });

  it("says when Provenza's gateway read the state itself", async () => {
    api.getReviewPacket.mockResolvedValue(packet({ sha256: STATE_SHA, by: "http_gateway", values: { value: "open" } }));
    await openReview();
    expect(await screen.findByText("agent_approvals.state_title_gateway")).toBeTruthy();
    expect(screen.queryByText("agent_approvals.state_title")).toBeNull();
  });

  it("says so when retention erased the values", async () => {
    api.getReviewPacket.mockResolvedValue(packet({ sha256: STATE_SHA, by: "agent", values: null }));
    await openReview();
    expect(await screen.findByText("agent_approvals.state_erased")).toBeTruthy();
  });

  it("has every text in both languages", () => {
    for (const lang of [en, uz]) {
      const s = lang.agent_approvals as unknown as Record<string, string>;
      for (const k of ["state_title", "state_title_gateway", "state_erased", "state_sha", "state_hint"]) expect(s[k]).toBeTruthy();
    }
  });
});
