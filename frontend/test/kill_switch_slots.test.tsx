// The Kill Switch page with a module's parts (modules/slots.tsx): a part of
// the lift form may lift in its own way; without one nothing changes.
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useEffect } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { LiftWayT } from "@/lib/kill_switch_api";
import type { ModulePart, SlotProps } from "@/modules/slots";

vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { role: "admin" } }) }));
vi.mock("@/lib/signing", () => ({ signWithSessionKey: async () => "signed" }));
vi.mock("@/components/PageHeader", () => ({ PageHeader: ({ title }: { title: string }) => <h1>{title}</h1> }));
vi.mock("@/components/StopReceipt", () => ({ StopReceiptDetails: () => null }));
const http = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: http }));
const installed = vi.hoisted(() => ({ parts: [] as ModulePart[] }));
vi.mock("@/modules/installed", () => ({ get installedParts() { return installed.parts; } }));

import KillSwitchPage from "@/app/(app)/kill-switch/page";

const event = {
  id: 41, scope: "agent", agent_id: 7, team_id: null, target_name: "bot", reason: "incident", active: true,
  agents: [{ id: 7, name: "bot" }], chains: [], team_ids: [], created_at: "2026-12-25T10:00:00Z", created_by: 1,
  created_by_email: "a@b.c", lifted_at: null, lifted_by: null, lifted_by_email: null, lift_reason: null,
  lift_result: null, lift_proof: null,
};
const mine = vi.fn<LiftWayT["lift"]>();
let ready = true;
let label: string | undefined;
function Way({ stop, setWay }: SlotProps["stop-lift"]) {
  useEffect(() => { setWay({ ready, label, lift: mine } satisfies LiftWayT); return () => setWay(null); }, [setWay]);
  return <p>until, for stop {stop.id}</p>;
}
const Below = ({ events }: SlotProps["kill-switch"]) => <p>{events.length} stop known</p>;

beforeEach(() => {
  ready = true;
  label = undefined;
  mine.mockReset().mockResolvedValue({ ...event, active: false } as never);
  installed.parts = [];
  http.post.mockReset().mockImplementation(async (url: string) =>
    ({ data: url.endsWith("/statement") ? { statement: { session_id: "s" } } : { ...event, active: false } }));
  http.get.mockReset().mockImplementation(async (url: string) => {
    if (url === "/system/modules") return { data: { modules: [{ name: "example" }] } };
    if (url === "/kill-switch") return { data: { traffic_stopped: false, all_agents_stopped: false, active: [event], agents: {} } };
    if (url === "/kill-switch/events") return { data: [event] };
    return { data: { items: [] } };
  });
});
const openForm = async () => {
  render(<KillSwitchPage />);
  fireEvent.click(await screen.findByRole("button", { name: "Lift" }));
};
const confirm = () => screen.getByRole("button", { name: "Lift this stop" }) as HTMLButtonElement;

describe("the kill switch page", () => {
  it("lifts as always without a part, and asks nothing about modules", async () => {
    await openForm();
    fireEvent.click(confirm());
    await waitFor(() => expect(http.post).toHaveBeenCalledWith("/kill-switch/events/41/lift",
      { reason: null, statement: { session_id: "s" }, signature: "signed" }));
    expect(http.get).not.toHaveBeenCalledWith("/system/modules");
  });

  it("lifts in the part's way, once the part is ready", async () => {
    installed.parts = [{ module: "example", slot: "stop-lift", component: Way }, { module: "example", slot: "kill-switch", component: Below }];
    await openForm();
    expect(await screen.findByText("until, for stop 41")).toBeTruthy();
    expect(await screen.findByText("1 stop known")).toBeTruthy();
    fireEvent.click(confirm());
    await waitFor(() => expect(mine).toHaveBeenCalledWith(41, ""));
    expect(http.post).not.toHaveBeenCalled();
  });

  it("says what the part says when the stop is not lifted yet", async () => {
    label = "Ask for it";
    mine.mockResolvedValue({ notice: "Asked." });
    installed.parts = [{ module: "example", slot: "stop-lift", component: Way }];
    await openForm();
    fireEvent.click(await screen.findByRole("button", { name: "Ask for it" }));
    expect(await screen.findByText("Asked.")).toBeTruthy();
    expect(screen.queryByText(/^Lifted:/)).toBeNull();
  });

  it("does not lift while the part is not filled in", async () => {
    ready = false;
    installed.parts = [{ module: "example", slot: "stop-lift", component: Way }];
    await openForm();
    await screen.findByText("until, for stop 41");
    await waitFor(() => expect(confirm().disabled).toBe(true));
  });
});
