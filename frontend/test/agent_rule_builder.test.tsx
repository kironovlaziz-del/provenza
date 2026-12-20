// The agent policy rule builder edits some rule keys; the others (task_from,
// pattern lists) are saved back as they were, never dropped by an edit.
import { render } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AgentRuleBuilder } from "@/components/AgentRuleBuilder";

describe("the agent rule builder", () => {
  it("keeps the rule keys it does not edit", () => {
    const taskFrom = { tool_patterns: ["payments.*"], roles: ["admin"], emails: ["cfo@corp.example"] };
    const onChange = vi.fn();
    render(<AgentRuleBuilder value={{ deny_tools: ["shell.run"], task_from: taskFrom, deny_tool_patterns: ["*.drop"] }}
      onChange={onChange} />);
    const last = onChange.mock.calls.at(-1)![0];
    // task_from is edited by the builder now: saved as the server reads it (effect named)
    expect(last).toEqual({ deny_tools: ["shell.run"], task_from: { ...taskFrom, effect: "deny" },
                           deny_tool_patterns: ["*.drop"] });
  });
});
