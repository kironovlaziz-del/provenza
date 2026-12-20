// Accessibility checks with axe-core on a rendered tree. jsdom lays nothing
// out, so the rules that need a real page (colour contrast, what is scrolled
// into view) are left to a browser; every structural rule runs: labels, names,
// roles, ARIA, headings, ids, lists, tables.
import axe from "axe-core";
import { expect } from "vitest";

const NEEDS_LAYOUT = ["color-contrast", "color-contrast-enhanced", "scrollable-region-focusable", "target-size"];

export async function axeViolations(root: Element): Promise<string[]> {
  const result = await axe.run(root, {
    rules: Object.fromEntries(NEEDS_LAYOUT.map((id) => [id, { enabled: false }])),
    resultTypes: ["violations"],
  });
  return result.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
}

export async function expectAccessible(root: Element) {
  expect(await axeViolations(root)).toEqual([]);
}
