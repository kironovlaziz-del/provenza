// Stopping, signed: an approver always, an administrator when the key is there.
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const who = vi.hoisted(() => ({ role: "approver" }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { role: who.role } }) }));
const sign = vi.hoisted(() => vi.fn());
vi.mock("@/lib/signing", () => ({ signWithSessionKey: sign }));
vi.mock("@/components/PageHeader", () => ({ PageHeader: ({ title }: { title: string }) => <h1>{title}</h1> }));
vi.mock("@/components/StopReceipt", () => ({ StopReceiptDetails: () => null }));
const http = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: http }));

import KillSwitchPage from "@/app/(app)/kill-switch/page";
import { SIGN_WAIT_MS, stopAgent, stopScope } from "@/lib/kill_switch_api";

const E = "/kill-switch/events";
const input = { scope: "agent" as const, target_id: 7, reason: "odd payouts" };
const signed = { ...input, statement: { session_id: "s" }, signature: "signed" };
const stops = () => http.post.mock.calls.filter(([url]) => url === E).map(([, body]) => body);
const event = (id: number, engage_proof: object | null, created_by: number | null = 1) => ({
  id, scope: "agent", agent_id: 7, team_id: null, target_name: "bot", reason: "incident", active: true, agents: [],
  chains: [], team_ids: [], created_at: "2026-12-27T10:00:00Z", created_by, created_by_email: "a@b.c", engage_proof,
  lifted_at: null, lifted_by: null, lifted_by_email: null, lift_reason: null, lift_result: null, lift_proof: null,
});

beforeEach(() => {
  who.role = "approver";
  sign.mockReset().mockResolvedValue("signed");
  http.post.mockReset().mockImplementation(async (url: string) =>
    ({ data: url.endsWith("/statement") ? { statement: { session_id: "s" } } : { id: 1 } }));
  const events = [event(1, { signature: "x" }), event(2, null), event(3, null, null)];
  http.get.mockReset().mockImplementation(async (url: string) => {
    if (url === "/kill-switch") return { data: { traffic_stopped: false, all_agents_stopped: false, active: [], agents: {} } };
    return { data: url === E ? events : { items: [] } };
  });
});
afterEach(() => { vi.useRealTimers(); cleanup(); });

describe("a stop", () => {
  it("is signed", async () => {
    await stopScope(input, false);
    await stopScope(input, true);
    expect(stops()).toEqual([signed, signed]);
  });

  it("of an approver is not sent without a signature", async () => {
    sign.mockRejectedValue(new Error("no key"));
    await expect(stopScope(input, false)).rejects.toMatchObject({ response: { data: { detail: "session.no_key" } } });
    expect(stops()).toEqual([]);
  });

  it("of an administrator goes ahead when there is no key", async () => {
    sign.mockRejectedValue(new Error("no key"));
    await stopScope(input, true);
    expect(stops()).toEqual([input]);
  });

  it("of an administrator does not wait for a key that does not answer", async () => {
    vi.useFakeTimers();
    sign.mockReturnValue(new Promise(() => undefined));
    const done = stopScope(input, true);
    await vi.advanceTimersByTimeAsync(SIGN_WAIT_MS);
    await done;
    expect(stops()).toEqual([input]);
  });

  it("of an administrator goes ahead when the signature is refused, and is not repeated on another error", async () => {
    const refuse = (status: number) => http.post.mockImplementation(async (url: string, body: object) => {
      if (url.endsWith("/statement")) return { data: { statement: { session_id: "s" } } };
      if ("signature" in body) throw { response: { status } };
      return { data: { id: 1 } };
    });
    refuse(403);
    await stopScope(input, true);
    expect(stops()).toEqual([signed, input]);
    http.post.mockClear();
    refuse(409);
    await expect(stopScope(input, true)).rejects.toMatchObject({ response: { status: 409 } });
    expect(stops()).toEqual([signed]);
  });

  it("from an agent's page always has a reason the server takes", async () => {
    for (const reason of ["", "x", "odd payouts"]) await stopAgent(7, reason, false);
    expect(stops().map((b) => (b as { reason: string }).reason)).toEqual(
      ["Agent stopped (no reason given)", "Agent stopped (x)", "odd payouts"]);
  });
});

describe("the kill switch page", () => {
  const levels = () => screen.getAllByRole("radio").length;

  it("offers an approver an agent and a team, and no lift", async () => {
    render(<KillSwitchPage />);
    await screen.findAllByText("Signed");
    expect(levels()).toBe(2);
    expect(screen.queryByRole("button", { name: "Lift" })).toBeNull();
    expect(screen.getAllByText("Signed")).toHaveLength(1);
    expect(screen.getAllByText("Not signed")).toHaveLength(1);      // nothing on the stop no person made
  });

  it("offers an administrator every level, and an auditor none", async () => {
    who.role = "admin";
    render(<KillSwitchPage />);
    await screen.findAllByText("Signed");
    expect(levels()).toBe(4);
    cleanup();
    who.role = "auditor";
    render(<KillSwitchPage />);
    await screen.findAllByText("Signed");
    expect(screen.queryAllByRole("radio")).toHaveLength(0);
  });
});
