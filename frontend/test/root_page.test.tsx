// The page at / (app/page.tsx): the welcome page only where a public demo is
// set up; any other server sends a visitor to sign in, and a signed-in user on
// to the dashboard.
import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import RootPage from "@/app/page";

const replace = vi.fn();
let user: object | null = null;
let demoEnabled = false;
let configFails = false;
vi.mock("next/navigation", () => ({ useRouter: () => ({ replace }) }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user, loading: false, enterDemo: vi.fn() }) }));
vi.mock("@/lib/api", () => ({
  getAuthConfig: async () => {
    if (configFails) throw new Error("down");
    return { signup_enabled: false, demo_enabled: demoEnabled };
  },
}));

describe("the page at /", () => {
  beforeEach(() => {
    replace.mockReset();
    user = null;
    demoEnabled = false;
    configFails = false;
    vi.spyOn(HTMLCanvasElement.prototype, "getContext").mockReturnValue(null);
  });

  it("sends a visitor to sign in on a server without a public demo", async () => {
    render(<RootPage />);
    await waitFor(() => expect(replace).toHaveBeenCalledWith("/login"));
    expect(screen.queryByRole("heading", { level: 1 })).toBeNull();
  });

  it("sends a visitor to sign in when the server cannot say", async () => {
    configFails = true;
    render(<RootPage />);
    await waitFor(() => expect(replace).toHaveBeenCalledWith("/login"));
  });

  it("shows the welcome page where a public demo is set up", async () => {
    demoEnabled = true;
    render(<RootPage />);
    expect((await screen.findByRole("heading", { level: 1 })).textContent).toContain("Every AI agent is checked before it acts.");
    expect(replace).not.toHaveBeenCalled();
  });

  it("sends a signed-in user to the dashboard", async () => {
    user = { id: 1 };
    demoEnabled = true;
    render(<RootPage />);
    await waitFor(() => expect(replace).toHaveBeenCalledWith("/dashboard"));
  });
});
