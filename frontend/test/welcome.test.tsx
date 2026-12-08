// The welcome page at / (components/Welcome.tsx): its texts exist in every
// language, the call it plays runs through both scenarios, and it leads to
// the sign-in page.
import { act, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import en from "@/locales/en.json";
import uz from "@/locales/uz.json";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { START, Welcome, nextCall } from "@/components/Welcome";

const enterDemo = vi.fn(async () => undefined);
let demoEnabled = false;
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ enterDemo }) }));
vi.mock("@/lib/api", () => ({ getAuthConfig: async () => ({ signup_enabled: false, demo_enabled: demoEnabled }) }));

type Tree = { [k: string]: unknown };

function shape(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(shape);
  if (v && typeof v === "object") return Object.fromEntries(Object.keys(v as Tree).sort().map((k) => [k, shape((v as Tree)[k])]));
  return typeof v;
}

describe("welcome page", () => {
  it("has the same texts in English and Uzbek", () => {
    expect(shape(uz.welcome)).toEqual(shape(en.welcome));
    expect(en.welcome.caps).toHaveLength(8);
    for (const e of [...en.welcome.events, ...uz.welcome.events]) expect(["solid", "ghost", "dash"]).toContain(e.kind);
  });

  it("plays eight steps, holds the last one, then the other scenario", () => {
    let c = { mode: "allow" as const, step: 0, hold: 0 } as ReturnType<typeof nextCall>;
    for (let i = 0; i < 7; i++) c = nextCall(c);
    expect(c).toEqual({ mode: "allow", step: 7, hold: 0 });
    for (let i = 0; i < 3; i++) c = nextCall(c);
    expect(c.step).toBe(7);
    c = nextCall(c);
    expect(c).toEqual({ mode: "deny", step: 0, hold: 0 });
  });

  it("leads to the sign-in page and shows the refusal", async () => {
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    render(<Welcome />);
    expect(screen.getByRole("heading", { level: 1 }).textContent).toContain("Every AI agent is checked before it acts.");
    const signIn = screen.getAllByRole("link").filter((a) => a.getAttribute("href") === "/login");
    expect(signIn.length).toBeGreaterThanOrEqual(3);
    expect(screen.getByRole("link", { name: "White paper" }).getAttribute("href")).toBe("/whitepaper");
    act(() => screen.getByRole("button", { name: "Refused by policy" }).click());
    expect(screen.getByRole("button", { name: "Refused by policy" }).getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByText("Scenario: refused by policy")).toBeTruthy();
    // no public demo on this server: nothing offers one
    expect(screen.queryByRole("button", { name: "Try the demo" })).toBeNull();
  });

  it("offers the demo in one click where one is set up", async () => {
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    demoEnabled = true;
    render(<Welcome />);
    const buttons = await screen.findAllByRole("button", { name: "Try the demo" });
    expect(buttons).toHaveLength(2);
    // the usual sign-in stays, in the header
    expect(screen.getAllByRole("link").some((a) => a.getAttribute("href") === "/login")).toBe(true);
    await act(async () => buttons[0].click());
    expect(enterDemo).toHaveBeenCalledTimes(1);
    demoEnabled = false;
  });

  it("shows three ways to start, each with a command to copy", async () => {
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
    const writeText = vi.fn(async () => undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(<Welcome />);
    expect(screen.getByRole("heading", { level: 2, name: "Start in minutes" })).toBeTruthy();
    // no server first: the SDK, standalone
    expect(screen.getByText(/pip install provenza/)).toBeTruthy();
    expect(screen.getByRole("link", { name: /Try it without a server/ }).getAttribute("href")).toContain("try-without-a-server.md");
    act(() => screen.getByRole("button", { name: "On your computer" }).click());
    expect(screen.getByText(/docker compose -f docker-compose.try.yml up -d/)).toBeTruthy();
    await act(async () => screen.getByRole("button", { name: "Copy: On your computer" }).click());
    expect(writeText).toHaveBeenCalledWith(START[1].code);
    expect(screen.getByRole("button", { name: "Copy: On your computer" }).textContent).toBe("Copied");
    act(() => screen.getByRole("button", { name: "On a server" }).click());
    expect(screen.getByText(/sudo \.\/install\.sh/)).toBeTruthy();
    expect(screen.getByText("LangGraph")).toBeTruthy();
  });

  it("points its commands and links at files that exist", () => {
    const repo = resolve(import.meta.dirname, "../..");
    for (const f of ["docs/try-without-a-server.md", "docs/quickstart.md", "docs/README.md", "docker-compose.try.yml", "install.sh"]) {
      expect(existsSync(resolve(repo, f)), f).toBe(true);
    }
    expect(START.map((w) => w.key)).toEqual(["sdk", "local", "server"]);
  });
});
