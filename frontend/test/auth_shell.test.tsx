import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { AuthShell } from "@/components/AuthShell";
import { THEME_KEY, loadTheme } from "@/lib/theme";
import { expectAccessible } from "./axe";

afterEach(() => {
  window.localStorage.clear();
  document.documentElement.removeAttribute("data-theme");
});

describe("sign-in frame", () => {
  it("shows the theme chosen in the console, dark when none was", () => {
    render(<AuthShell><h1>Sign in</h1></AuthShell>);
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    window.localStorage.setItem(THEME_KEY, JSON.stringify("light"));
    render(<AuthShell><h1>Sign in</h1></AuthShell>);
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
  });

  it("falls back to dark on a value it does not know", () => {
    window.localStorage.setItem(THEME_KEY, "light");   // not JSON
    expect(loadTheme()).toBe("dark");
  });

  it("keeps the form first and has no accessibility problem", async () => {
    const { container } = render(<AuthShell><h1>Sign in</h1></AuthShell>);
    const form = screen.getByRole("heading", { name: "Sign in" });
    const lang = screen.getByRole("combobox");
    expect(form.compareDocumentPosition(lang) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await expectAccessible(container);
  });
});
