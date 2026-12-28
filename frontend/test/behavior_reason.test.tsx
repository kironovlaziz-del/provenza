// Why an agent was quarantined: a reason this console does not know is not
// shown as a behaviour score.
import { render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import i18n from "@/lib/i18n";
import AgentBehaviorPage from "@/app/(app)/agent-behavior/page";

vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { id: 1, role: "admin", email: "a@example.com" }, loading: false }) }));
const http = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn() }));
vi.mock("@/lib/api", async (real) => ({ ...(await real<object>()), api: http }));

const agent = (agent_id: number, reason: string, score: number | null = null) => ({ agent_id, name: `bot-${agent_id}`, status: "quarantined",
  baseline: null, quarantine: { incident_id: agent_id, at: null, reason, tool: null, count: null, refusals: [], score, signals: [] } });

it("names a reason of its own, one of a module, and one nobody has named", async () => {
  i18n.addResourceBundle("en", "translation", { behavior: { why_named_by_a_module: "a module says why" } }, true, false);
  http.get.mockResolvedValue({ data: {
    settings: { mode: "enforce", threshold: 60, min_samples: 100, baseline_days: 14, containment_enabled: true, containment_max_boundary: 3,
      containment_window_seconds: 600, tripwire_tools: [] },
    agents: [agent(1, "behavior", 71), agent(2, "named_by_a_module"), agent(3, "something_new")], anomalies: [], weights: {},
    bounds: { threshold: [1, 100], min_samples: [1, 1000], baseline_days: [1, 90], containment_max_boundary: [1, 100], containment_window_seconds: [60, 86400] } } });
  const { container } = render(<AgentBehaviorPage />);
  await screen.findAllByText(/bot-2/);
  expect(container.textContent).toContain("behaviour score 71");
  expect(container.textContent).toContain("a module says why");
  expect(container.textContent).toContain("Something new");
  expect(container.textContent).not.toContain("behaviour score 0");
});
