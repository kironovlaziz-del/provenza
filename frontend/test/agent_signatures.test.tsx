// Who added an agent and who answers for it: a token is signed as it is issued
// (and says so when it was not), and an agent's page shows both people and lets
// the owner - only them - sign.
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { expectAccessible } from "./axe";

const http = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }));
vi.mock("@/lib/api", () => ({ api: http }));
const signing = vi.hoisted(() => ({ signWithSessionKey: vi.fn(async () => "c2ln") }));
vi.mock("@/lib/signing", () => signing);
const who = vi.hoisted(() => ({ user: { id: 7, role: "admin" } }));
vi.mock("@/lib/auth", () => ({ useAuth: () => who }));

import { AgentAccountability } from "@/components/AgentAccountability";
import { EnrollmentSignature } from "@/components/EnrollmentSignature";
import { issueEnrollment, type EnrollmentT } from "@/lib/enrollment_api";

const SIG = { user_id: 7, signed_at: "2026-12-27T10:00:00Z", passkey_fingerprint: "SHA256:abc", statement_sha256: "0" };
const refuse = (detail: unknown) => Promise.reject({ response: { data: { detail } } });

beforeEach(() => {
  vi.clearAllMocks();
  who.user = { id: 7, role: "admin" };
});

describe("an enrollment token", () => {
  const answer = (statement: () => Promise<unknown>) => http.post.mockImplementation((url: string) => {
    if (url.endsWith("/statement")) return statement();
    if (url.endsWith("/sign")) return Promise.resolve({ data: SIG });
    return Promise.resolve({ data: { id: 5, token: "pvz_enr_x", signature: null, signature_required: false } });
  });

  it("is signed as it is issued", async () => {
    const statement = { session_id: "s1", enrollment_id: 5 };
    answer(() => Promise.resolve({ data: { statement } }));
    const issued = await issueEnrollment({ name: "bot" });
    expect(signing.signWithSessionKey).toHaveBeenCalledWith("s1", statement);
    expect(http.post).toHaveBeenLastCalledWith("/agent-enrollment/tokens/5/sign", { statement, signature: "c2ln" });
    const { container } = render(<EnrollmentSignature issued={issued} />);
    expect(screen.getByRole("status").textContent).toContain("signed");
    expect(screen.queryByRole("button")).toBeNull();
    await expectAccessible(container);
  });

  it("is there without a passkey too, says so, and can be signed afterwards", async () => {
    answer(() => refuse("session.not_certified"));
    const issued = await issueEnrollment({ name: "bot" });
    expect(issued.token).toBe("pvz_enr_x");
    render(<EnrollmentSignature issued={issued} />);
    expect(screen.getByText(/The token works/).textContent).toContain("Confirm this sign-in with your passkey");
    answer(() => Promise.resolve({ data: { statement: { session_id: "s1" } } }));
    fireEvent.click(screen.getByRole("button", { name: "Sign with my passkey" }));
    expect(await screen.findByText(/You signed what this token is for/)).toBeTruthy();
  });

  it("does not work unsigned where the organization wants it signed", () => {
    render(<EnrollmentSignature issued={{ id: 5, signature: null, signature_required: true } as EnrollmentT} />);
    expect(screen.getByText(/does not work before you sign it/)).toBeTruthy();
  });
});

describe("an agent's page", () => {
  const people = (owner: object, added: object = {}) => http.get.mockResolvedValue({ data: {
    added: { user_id: 3, name: "Steven", email: "s@x", at: "2026-12-01T10:00:00Z", how: "enrollment",
             signature: { ...SIG, user_id: 3 }, ...added },
    owner: { user_id: 7, name: "Ann", email: "a@x", since: "2026-12-20T10:00:00Z", signature: null, ...owner },
  } });
  const show = (more = {}) => render(<main><AgentAccountability agentId={9} keyFingerprint="SHA256:k" retired={false} {...more} /></main>);

  it("shows who added it, signed, and lets the new owner sign", async () => {
    people({});
    const { container } = show();
    const added = within((await screen.findByText("Steven")).parentElement as HTMLElement);
    expect(added.getByText("✓ signed")).toBeTruthy();
    expect(added.getByText(/with an enrollment token/)).toBeTruthy();
    expect(within(screen.getByText("Ann").parentElement as HTMLElement).getByText("not signed")).toBeTruthy();
    await expectAccessible(container);

    http.post.mockImplementation((url: string) =>
      Promise.resolve({ data: url.endsWith("/statement") ? { statement: { session_id: "s1" } } : SIG }));
    people({ signature: SIG });
    fireEvent.click(screen.getByRole("button", { name: "Sign for this agent" }));
    await waitFor(() => expect(http.post).toHaveBeenLastCalledWith("/agents/9/owner/sign", { statement: { session_id: "s1" }, signature: "c2ln" }));
    await waitFor(() => expect(screen.queryByText("not signed")).toBeNull());
    expect(screen.queryByRole("button", { name: "Sign for this agent" })).toBeNull();
  });

  it("offers it to nobody else, nor for a retired agent or one without a key", async () => {
    people({});
    const offered = async (more = {}) => {
      const r = show(more);
      await screen.findByText("Ann");
      const there = screen.queryByRole("button", { name: "Sign for this agent" }) !== null;
      r.unmount();
      return there;
    };
    expect(await offered()).toBe(true);
    expect(await offered({ retired: true })).toBe(false);
    expect(await offered({ keyFingerprint: null })).toBe(false);
    who.user = { id: 8, role: "admin" };
    expect(await offered()).toBe(false);
  });
});
