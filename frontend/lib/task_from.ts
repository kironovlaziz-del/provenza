// The task_from rule of an agent policy (backend/app/services/agent_policy_engine.py,
// task_from): a tool runs only for a task given by a person with one of the roles
// or e-mail addresses it names. Edited as a row of text fields; these turn the
// rule into the row and back, keeping what the server reads.

export type TaskFromEffect = "deny" | "approval";

/** Only these people can give tasks at all (task mandates): admins and approvers. */
export const TASK_ROLES = ["admin", "approver"] as const;

export interface TaskFromRow {
  patterns: string; // tool patterns, comma- or line-separated
  roles: string[];
  emails: string;   // comma- or line-separated
  effect: TaskFromEffect;
}

export interface TaskFromRule {
  tool_patterns: string[];
  roles: string[];
  emails: string[];
  effect: TaskFromEffect;
}

function list(s: string): string[] {
  return s.split(/[,\n]/).map((x) => x.trim()).filter(Boolean);
}

function texts(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

/** The row for a rule as stored (anything malformed reads as empty, as the server ignores it). */
export function taskFromRow(rule: unknown): TaskFromRow {
  const r = (rule && typeof rule === "object" && !Array.isArray(rule) ? rule : {}) as Record<string, unknown>;
  return {
    patterns: texts(r.tool_patterns).join(", "),
    roles: texts(r.roles),
    emails: texts(r.emails).join(", "),
    effect: r.effect === "approval" ? "approval" : "deny",
  };
}

/** The rule for a row; null when it names no tool (a rule that applies to nothing is not saved). */
export function taskFromRule(row: TaskFromRow): TaskFromRule | null {
  const tool_patterns = list(row.patterns);
  if (!tool_patterns.length) return null;
  return {
    tool_patterns,
    roles: [...new Set(row.roles)],
    emails: [...new Set(list(row.emails).map((e) => e.toLowerCase()))],
    effect: row.effect,
  };
}

/** A rule that names tools but nobody: every call to them is refused (or held). */
export function namesNobody(row: TaskFromRow): boolean {
  return list(row.patterns).length > 0 && row.roles.length === 0 && list(row.emails).length === 0;
}
