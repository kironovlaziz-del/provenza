// What this console is built with (modules/installed.ts). An image with
// modules replaces that file, and this one with it.
import { expect, it } from "vitest";
import { installedParts } from "@/modules/installed";

it("comes with no module", () => {
  expect(installedParts).toEqual([]);
});
