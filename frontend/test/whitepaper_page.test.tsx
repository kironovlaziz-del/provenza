// The white paper at /whitepaper (app/whitepaper/page.tsx): shown only where a
// public demo is set up, like the welcome page; its links and its PDF point
// at files that exist in the repository.
import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { existsSync } from "node:fs";
import { resolve } from "node:path";
import WhitePaperPage from "@/app/whitepaper/page";
import { PDF_PATH, PDF_URL } from "@/components/WhitePaper";

const replace = vi.fn();
let demoEnabled = false;
let configFails = false;
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace }) }));
vi.mock("@/lib/api", () => ({
  getAuthConfig: async () => {
    if (configFails) throw new Error("down");
    return { signup_enabled: false, demo_enabled: demoEnabled };
  },
}));

describe("the white paper page", () => {
  beforeEach(() => {
    replace.mockReset();
    demoEnabled = false;
    configFails = false;
  });

  it("sends a visitor to sign in on a server without a public demo", async () => {
    render(<WhitePaperPage />);
    await waitFor(() => expect(replace).toHaveBeenCalledWith("/login"));
    expect(screen.queryByRole("heading", { level: 1 })).toBeNull();
  });

  it("sends a visitor to sign in when the server cannot say", async () => {
    configFails = true;
    render(<WhitePaperPage />);
    await waitFor(() => expect(replace).toHaveBeenCalledWith("/login"));
  });

  it("shows the white paper where a public demo is set up", async () => {
    demoEnabled = true;
    render(<WhitePaperPage />);
    expect((await screen.findByRole("heading", { level: 1 })).textContent).toBe("Governing AI agents you can prove");
    const sections = screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent);
    expect(sections).toHaveLength(9);
    expect(sections[0]).toBe("1. Executive summary");
    expect(sections[7]).toBe("8. Limits");
    expect(screen.getAllByRole("img")).toHaveLength(2);
    for (const a of screen.getAllByRole("link", { name: /PDF/ })) expect(a.getAttribute("href")).toBe(PDF_URL);
    expect(replace).not.toHaveBeenCalled();
  });

  it("points at files that exist", () => {
    const repo = resolve(import.meta.dirname, "../..");
    for (const f of [PDF_PATH, "docs/limits.md", "docs/security-model.md", "docs/assurance-case.md", "docs/architecture.md",
      "docs/proof-of-authority.md", "docs/audit-proofs.md", "docs/pvp/spec.md", "docs/try-without-a-server.md", "docs/quickstart.md", "docker-compose.try.yml"]) {
      expect(existsSync(resolve(repo, f)), f).toBe(true);
    }
  });
});
