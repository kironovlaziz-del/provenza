// The signed-policy panel while a kill-switch stop is in force: the stop is no
// change to sign, and preparing a release then asks first.
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import "@/lib/i18n";
import { SignedPolicyPanel } from "@/components/SignedPolicyPanel";
import { expectAccessible } from "./axe";

const yes = vi.hoisted(() => vi.fn());
const http = vi.hoisted(() => ({ state: vi.fn(), prepare: vi.fn() }));
vi.mock("@/components/Dialog", () => ({ confirmDialog: yes }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { id: 1, role: "admin" }, session: { has_passkey: true } }) }));
vi.mock("@/lib/policy_release_api", () => ({
  getReleaseState: http.state, prepareRelease: http.prepare, saveReleaseSettings: vi.fn(), signRelease: vi.fn(), withdrawRelease: vi.fn() }));

const doc = { version: 1, sha256: "a".repeat(64) };
const release = { id: 1, number: 7, status: "in_force", created_at: "2026-12-01T00:00:00Z", in_force_at: "2026-12-01T00:00:00Z",
  not_after: 1900000000, offline_seconds: 900, bundle: doc, manifest: doc, quorum: 1, signers: [], problem: null, expired: false };
const state = (more: object = {}) => ({
  settings: { quorum: 1, validity_days: 90, offline_seconds: 900, proxy_binaries: [], proxy_configs: [], enforcement: "observe" },
  in_force: release, draft: null, unsigned_changes: [], unsigned_count: 0, held_by_stop: [], ...more });
const prepare = () => fireEvent.click(screen.getByRole("button", { name: "Prepare a release of the changes" }));

beforeEach(() => {
  yes.mockReset().mockResolvedValue(false);
  http.prepare.mockReset().mockResolvedValue(state());
  http.state.mockReset().mockResolvedValue(state());
});

describe("signed policy while a stop is in force", () => {
  it("says that the stop needs no signature", async () => {
    http.state.mockResolvedValue(state({ held_by_stop: ["a1", "a2", "a3", "a4", "a5", "a6", "a7"] }));
    const { container } = render(<main><SignedPolicyPanel /></main>);
    expect(await screen.findByText(/Stopped by the kill switch: a1, a2, a3, a4, a5 \+2\. That needs no signature/)).toBeTruthy();
    expect(screen.getByText("The working copy is exactly what is signed.")).toBeTruthy();
    await expectAccessible(container);
  });

  it("asks before a release is prepared, and only then", async () => {
    http.state.mockResolvedValue(state({ held_by_stop: ["billing-bot"] }));
    render(<SignedPolicyPanel />);
    await screen.findByText(/Stopped by the kill switch/);
    prepare();
    await waitFor(() => expect(yes).toHaveBeenCalledTimes(1));
    expect(yes.mock.calls[0][0]).toContain("Better lift the stop first");
    expect(http.prepare).not.toHaveBeenCalled();
    yes.mockResolvedValue(true);
    prepare();
    await waitFor(() => expect(http.prepare).toHaveBeenCalledTimes(1));
  });

  it("asks nothing without a stop", async () => {
    render(<SignedPolicyPanel />);
    await screen.findByText(/Release #7 is in force/);
    prepare();
    await waitFor(() => expect(http.prepare).toHaveBeenCalledTimes(1));
    expect(yes).not.toHaveBeenCalled();
    expect(screen.queryByText(/Stopped by the kill switch/)).toBeNull();
  });

  it("warns on a draft that would keep an agent stopped", async () => {
    http.state.mockResolvedValue(state({ draft: { ...release, id: 2, number: 8, status: "draft", changes: [], can_sign: true, stopped_agents: ["billing-bot"] } }));
    render(<SignedPolicyPanel />);
    expect((await screen.findByRole("alert")).textContent).toContain("Withdraw it, and prepare a new one when the stop is lifted");
    expect(screen.getByRole("button", { name: "Sign with passkey" })).toBeTruthy();
  });
});
