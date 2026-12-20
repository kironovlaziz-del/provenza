// The console's state and task_from fields (PR A's API): an HTTP tool's state
// URL and pointer, an MCP tool's state tool, and the task_from rule - each says
// what is wrong before it is sent, saves what the server reads, and passes axe.
import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { expectAccessible } from "./axe";

const gw = vi.hoisted(() => ({
  apiUrl: (p: string) => `https://provenza.test/api/v1${p}`,
  listHttpTools: vi.fn(),
  createHttpTool: vi.fn(),
  updateHttpTool: vi.fn(),
  listMcpTools: vi.fn(),
  approveMcpTool: vi.fn(),
  blockMcpTool: vi.fn(),
  setMcpStateTool: vi.fn(),
  listMcpServers: vi.fn(),
  createMcpServer: vi.fn(),
  updateMcpServer: vi.fn(),
  deleteMcpServer: vi.fn(),
  syncMcpServer: vi.fn(),
  MCP_PROTOCOLS: ["auto"],
}));
vi.mock("@/lib/gateways_api", () => gw);
vi.mock("@/components/gateways/SealedCredential", () => ({ SealedCredential: () => null, sealNew: vi.fn() }));

import { AgentRuleBuilder } from "@/components/AgentRuleBuilder";
import { HttpTools } from "@/components/gateways/HttpTools";
import { McpServerTools } from "@/components/gateways/McpServers";

const TOOL = {
  id: 7, name: "crm.set_tier", description: null, method: "PATCH", url: "https://crm.example/customers/{id}",
  input_schema: { type: "object", properties: { id: { type: "string" }, tier: { type: "string" } } },
  auth_header: "Authorization", has_secret: false, credential_source: "none", timeout_seconds: 30,
  max_response_bytes: 1, send_permit: true, body_encoding: "json", enabled: true, digest: "a".repeat(64),
  registry_entry_id: 1, created_at: "2026-12-01T00:00:00Z", updated_at: null, state_url: null, state_pointer: null,
};

beforeEach(() => {
  vi.clearAllMocks();
});

describe("an HTTP tool's state", () => {
  it("is set on a tool, checked as typed, and cleared", async () => {
    gw.listHttpTools.mockResolvedValue([TOOL]);
    gw.updateHttpTool.mockResolvedValue(TOOL);
    const { container } = render(<HttpTools />);
    fireEvent.click(await screen.findByRole("button", { name: "State" }));
    const url = screen.getByLabelText("State URL (GET)");
    const ptr = screen.getByLabelText("Part of the answer (JSON pointer)");

    fireEvent.change(url, { target: { value: "https://other.example/c/{id}" } });
    expect(screen.getByRole("alert").textContent).toContain("same origin");
    fireEvent.change(url, { target: { value: "https://crm.example/c/{nope}" } });
    expect(screen.getByRole("alert").textContent).toContain("does not declare");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(gw.updateHttpTool).not.toHaveBeenCalled();

    fireEvent.change(url, { target: { value: "https://crm.example/customers/{id}" } });
    fireEvent.change(ptr, { target: { value: "status" } });
    expect(screen.getByRole("alert").textContent).toContain("starts with /");
    fireEvent.change(ptr, { target: { value: "/customer/tier" } });
    expect(screen.queryByRole("alert")).toBeNull();
    await expectAccessible(container);

    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(gw.updateHttpTool).toHaveBeenCalledWith(7, {
      state_url: "https://crm.example/customers/{id}", state_pointer: "/customer/tier" }));
  });

  it("shows where a tool's state is read, and clearing the URL clears the pointer too", async () => {
    gw.listHttpTools.mockResolvedValue([{ ...TOOL, state_url: "https://crm.example/customers/{id}", state_pointer: "/tier" }]);
    gw.updateHttpTool.mockResolvedValue(TOOL);
    const { container } = render(<HttpTools />);
    expect(await screen.findByText(/State read from GET https:\/\/crm\.example\/customers\/\{id\}/)).toBeTruthy();
    await expectAccessible(container);
    fireEvent.click(screen.getByRole("button", { name: "State" }));
    fireEvent.change(screen.getByLabelText("State URL (GET)"), { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(gw.updateHttpTool).toHaveBeenCalledWith(7, { state_url: null, state_pointer: null }));
  });
});

describe("an MCP tool's state tool", () => {
  const SERVER = { id: 3, slug: "files", name: "Files", url: "https://mcp.example", protocol: "auto" };
  const mcp = (over: Record<string, unknown>) => ({
    id: 1, name: "write", exposed_name: "files.write", title: null, description: null, digest: "b".repeat(64),
    registry_entry_id: 1, status: "approved", pinned_digest: "b".repeat(64), served: true, removed_at: null,
    definition: {}, hidden: [], hidden_level: "clean", state_tool: null, ...over,
  });

  it("offers only approved, served, read-only tools of the server", async () => {
    gw.listMcpTools.mockResolvedValue([
      mcp({}),
      mcp({ id: 2, name: "status", exposed_name: "files.status", definition: { annotations: { readOnlyHint: true } } }),
      mcp({ id: 3, name: "read", exposed_name: "files.read" }),
      mcp({ id: 4, name: "peek", exposed_name: "files.peek", status: "pending", definition: { annotations: { readOnlyHint: true } } }),
    ]);
    gw.setMcpStateTool.mockResolvedValue({});
    const { container } = render(<McpServerTools server={SERVER as never} onChange={() => undefined} />);
    const select = (await screen.findAllByLabelText("State read by"))[0] as HTMLSelectElement;
    expect([...select.options].map((o) => o.value)).toEqual(["", "status"]);
    await expectAccessible(container);
    fireEvent.change(select, { target: { value: "status" } });
    await waitFor(() => expect(gw.setMcpStateTool).toHaveBeenCalledWith(3, 1, "status"));
  });
});

describe("the task_from rule", () => {
  it("is edited as fields and saved as the server reads it", async () => {
    const onChange = vi.fn();
    const { container } = render(<AgentRuleBuilder value={{}} onChange={onChange} />);
    fireEvent.click(screen.getByRole("button", { name: /Only for a task from certain people/ }));
    const group = screen.getByRole("group", { name: /Only for a task from certain people/ });
    fireEvent.change(within(group).getByLabelText("Tools (patterns, comma-separated)"), { target: { value: "payments.*, prod.deploy" } });
    fireEvent.click(within(group).getByLabelText("Approver"));
    fireEvent.change(within(group).getByLabelText(/Or by these people/), { target: { value: "CFO@Example.com" } });
    fireEvent.change(within(group).getByLabelText("Otherwise"), { target: { value: "approval" } });
    expect(onChange.mock.calls.at(-1)![0]).toEqual({ task_from: {
      tool_patterns: ["payments.*", "prod.deploy"], roles: ["admin", "approver"], emails: ["cfo@example.com"],
      effect: "approval" } });
    await expectAccessible(container);

    // naming nobody is allowed, but said
    fireEvent.click(within(group).getByLabelText("Administrator"));
    fireEvent.click(within(group).getByLabelText("Approver"));
    fireEvent.change(within(group).getByLabelText(/Or by these people/), { target: { value: "" } });
    expect(within(group).getByRole("status").textContent).toContain("No role or address");

    fireEvent.click(within(group).getByRole("button", { name: "Remove" }));
    expect(onChange.mock.calls.at(-1)![0]).toEqual({});
  });

  it("shows a stored rule", () => {
    const onChange = vi.fn();
    render(<AgentRuleBuilder value={{ task_from: { tool_patterns: ["db.*"], roles: ["admin"], emails: [], effect: "deny" } }}
                             onChange={onChange} />);
    expect((screen.getByLabelText("Tools (patterns, comma-separated)") as HTMLInputElement).value).toBe("db.*");
    expect((screen.getByLabelText("Administrator") as HTMLInputElement).checked).toBe(true);
    expect(onChange.mock.calls.at(-1)![0]).toEqual({ task_from: { tool_patterns: ["db.*"], roles: ["admin"], emails: [],
                                                                 effect: "deny" } });
  });
});
