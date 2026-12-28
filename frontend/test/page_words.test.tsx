// The words around a page: its title is the name the menu calls it by, long
// explanations open on request, an empty table says what comes next.
import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import en from "@/locales/en.json";
import uz from "@/locales/uz.json";
import { EmptyRow } from "@/components/EmptyRow";
import { Hint, splitHint } from "@/components/Hint";
import { PageHeader } from "@/components/PageHeader";
import { SECTIONS } from "@/lib/navigation";
import { expectAccessible } from "./axe";

let role = "admin";
vi.mock("next/navigation", () => ({ usePathname: () => "/agents" }));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => <a href={href} {...rest}>{children}</a> }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { id: 1, role } }) }));
vi.mock("@/lib/console_mode", () => ({ useConsoleMode: () => ["full", vi.fn()] }));

beforeEach(() => { role = "admin"; });

// nav label -> the page's title
const TITLES: Record<string, string> = {
  inbox: "inbox.title", approvals: "approvals.title_all", incidents: "incidents.title_all", inventory: "inventory.title", agents: "agents.title",
  providers: "providers.title", shadow_ai: "shadow_ai.title", agents_found: "found.title", agent_observability: "obs.title",
  connections: "connections.title", devices: "devices.title", agent_map: "agent_map.title", agent_chains: "chains.title", use_cases: "use_cases.title",
  teams: "teams.title", discovery: "discovery.title", policy_hierarchy: "ph.title", agent_policies: "agent_policies.title", tool_registry: "registry.title",
  agent_breaker: "breaker.title", agent_behavior: "behavior.title", audit: "audit.title", compliance: "compliance.title", kill_switch: "ks.title",
  profile: "profile.title", users: "users.title", notifications: "notifications.title", gateway: "gw.title", runtime: "rt.title",
  agent_identity: "identity.title", attestation: "attest.title", ingestion_sources: "ingestion_sources.title", domain_catalog: "domain_catalog.title",
  encryption_keys: "byok.title", retention: "retention.title", export_keys: "export_keys.title", system_status: "health.title", observability: "observability.title",
};
type Words = { [k: string]: string | Words };
const word = (all: unknown, key: string) => key.split(".").reduce<unknown>((o, k) => (o as Words)[k], all);

describe("a page's title", () => {
  const names = SECTIONS.flatMap((s) => s.pages).map((p) => p.labelKey.replace("sidebar.nav.", "")).filter((n) => !["settings", "help"].includes(n));
  it.each(names)("%s is what the menu calls it", (n) => {
    expect(TITLES[n], `add ${n} to TITLES`).toBeTruthy();
    for (const words of [en, uz]) expect(word(words, TITLES[n])).toBe(word(words, `sidebar.nav.${n}`));
  });
});

describe("a long explanation", () => {
  const rest = "The rest, e.g. google and v1.3.0 of it. " + "More of the same. ".repeat(12).trim();
  it("shows its first sentence and the rest on request", async () => {
    const { container } = render(<Hint text={`What this page is for, in one sentence. ${rest}`} />);
    expect(container.textContent).not.toContain("The rest");
    const more = screen.getByRole("button", { name: "Learn more" });
    expect(more.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(more);
    expect(container.textContent).toContain("More of the same.");
    expect(screen.getByRole("button", { name: "Show less" })).toBeTruthy();
    await expectAccessible(container);
  });
  it("leaves a short one whole, and loses no word of a long one", () => {
    expect(splitHint("Short. And whole.")).toEqual(["Short. And whole.", ""]);
    const [a, b] = splitHint(`What this page is for, in one sentence. ${rest}`);
    expect(`${a} ${b}`).toBe(`What this page is for, in one sentence. ${rest}`);
    expect(splitHint("x".repeat(300))[1]).toBe("");
  });
});

describe("an empty table", () => {
  const row = <table><tbody><EmptyRow cols={3} title="Nothing yet" hint="It comes from a source." action={{ href: "/ingestion-sources", label: "Sources" }} /></tbody></table>;
  it("says how it fills and links there", () => {
    render(row);
    expect(screen.getByRole("link", { name: "Sources" }).getAttribute("href")).toBe("/ingestion-sources");
  });
  it("offers no page the person may not open", () => {
    role = "user";
    render(row);
    expect(screen.getByText("It comes from a source.")).toBeTruthy();
    expect(screen.queryByRole("link")).toBeNull();
  });
});

describe("the pages behind More", () => {
  it("are in named groups", async () => {
    const { container } = render(<PageHeader title="Agents" />);
    fireEvent.click(screen.getByRole("button", { name: /More/ }));
    expect(screen.getAllByRole("group").map((g) => g.getAttribute("aria-label"))).toEqual(["Agents at work", "Devices and network", "Organization"]);
    expect(screen.getByRole("link", { name: "Teams & Roles" })).toBeTruthy();
    await expectAccessible(container);
  });
  it("leaves out a group with no page for this role", () => {
    role = "user";
    render(<PageHeader title="Agents" />);
    fireEvent.click(screen.getByRole("button", { name: /More/ }));
    expect(screen.getAllByRole("group")).toHaveLength(2);
  });
});
