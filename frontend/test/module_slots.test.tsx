// The console's slots for modules (modules/slots.tsx): without a module the
// console is exactly what it is without the slots; with one, its part shows
// only when the server runs it, and a broken part breaks nothing around it.
import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ModulePart } from "@/modules/slots";

const get = vi.fn();
vi.mock("@/lib/api", () => ({ api: { get: (...a: unknown[]) => get(...a) } }));

async function slot(parts: ModulePart[]) {
  vi.resetModules();
  vi.doMock("@/modules/installed", () => ({ installedParts: parts }));
  const { ModuleSlot } = await import("@/modules/slots");
  return render(<main><h1>Page</h1><ModuleSlot name="agent" agentId={7} /></main>);
}
const Part = ({ agentId }: { agentId: number }) => <p>part of agent {agentId}</p>;

beforeEach(() => {
  get.mockReset();
  get.mockResolvedValue({ data: { modules: [{ name: "example", version: "1" }] } });
});

describe("module slots", () => {
  it("add nothing without a part: no element, no request", async () => {
    const { container } = await slot([]);
    await new Promise((r) => setTimeout(r, 0));
    expect(container.innerHTML).toBe("<main><h1>Page</h1></main>");
    expect(get).not.toHaveBeenCalled();
  });

  it("show a part of a module the server runs, in its own slot only", async () => {
    await slot([
      { module: "example", slot: "agent", component: Part },
      { module: "example", slot: "runtime", component: () => <p>elsewhere</p> },
      { module: "other", slot: "agent", component: () => <p>not on</p> },
    ]);
    expect(await screen.findByText("part of agent 7")).toBeTruthy();
    expect(screen.queryByText("elsewhere")).toBeNull();
    expect(screen.queryByText("not on")).toBeNull();
  });

  it("show nothing to a role that may not ask", async () => {
    get.mockRejectedValue(new Error("403"));
    const { container } = await slot([{ module: "example", slot: "agent", component: Part }]);
    await new Promise((r) => setTimeout(r, 0));
    expect(container.innerHTML).toBe("<main><h1>Page</h1></main>");
  });

  it("keep an error of a part inside it", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    await slot([
      { module: "example", slot: "agent", component: () => { throw new Error("broken"); } },
    ]);
    expect((await screen.findByRole("alert")).textContent).toContain("example");
    expect(screen.getByRole("heading", { name: "Page" })).toBeTruthy();
  });

  it("ask again after another sign-in in the same tab", async () => {
    const parts: ModulePart[] = [{ module: "example", slot: "agent", component: Part }];
    get.mockResolvedValueOnce({ data: { modules: [] } }); // the public demo is told of none
    const first = await slot(parts);
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByText("part of agent 7")).toBeNull();
    first.unmount();
    const { ModuleSlot } = await import("@/modules/slots");
    (await import("@/lib/modules_api")).forgetModules();
    render(<ModuleSlot name="agent" agentId={7} />);
    expect(await screen.findByText("part of agent 7")).toBeTruthy();
  });
});
