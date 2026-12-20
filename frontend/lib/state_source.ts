// Where a gateway reads the state a call depends on (backend/app/pvp/gateway_state.py),
// checked here as the server checks it, so a form says what is wrong before it is sent:
// an HTTP tool's state URL is on the tool's own origin (its credential is never sent
// anywhere else) and its pointer is an RFC 6901 JSON pointer.

export const MAX_POINTER = 200;

/** The origin of an http(s) URL with {placeholders}, or null when it has none. */
export function originOf(url: string): string | null {
  try {
    const u = new URL(url.replace(/\{[A-Za-z_][A-Za-z0-9_]{0,63}\}/g, "x"));
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    return u.origin;
  } catch {
    return null;
  }
}

export function sameOrigin(a: string, b: string): boolean {
  const x = originOf(a);
  return x !== null && x === originOf(b);
}

/** Why a JSON pointer is refused, or null ("" means the whole answer). */
export function pointerProblem(ptr: string): "pointer_format" | null {
  if (ptr === "") return null;
  if (ptr.length > MAX_POINTER || !ptr.startsWith("/")) return "pointer_format";
  return null;
}

/** The {placeholders} in a URL template's path, in order (as the server reads them). */
export function placeholders(url: string): string[] {
  return [...url.split("?", 1)[0].matchAll(/\{([A-Za-z_][A-Za-z0-9_]{0,63})\}/g)].map((m) => m[1]);
}

/** Why a state URL is refused for a tool, or null. */
export function stateUrlProblem(stateUrl: string, toolUrl: string, schema: Record<string, unknown> | null):
    "state_other_origin" | "state_placeholder" | null {
  if (stateUrl === "") return null;
  if (!sameOrigin(stateUrl, toolUrl)) return "state_other_origin";
  if (schema === null) return null;   // no schema: the server accepts any placeholder
  const declared = new Set(Object.keys((schema.properties as Record<string, unknown>) || {}));
  if (placeholders(stateUrl).some((p) => !declared.has(p))) return "state_placeholder";
  return null;
}

/** A tool as far as reading another tool's state goes. */
export interface StateToolLike {
  name: string;
  status: string;
  served: boolean;
  removed_at: string | null;
  definition: Record<string, unknown>;
}

/** Whether a server marks its tool read-only (annotations.readOnlyHint === true). */
export function readOnly(tool: StateToolLike): boolean {
  const ann = (tool.definition || {}).annotations as Record<string, unknown> | undefined;
  return !!ann && ann.readOnlyHint === true;
}

/** The tools of the same server that can read `tool`'s state: approved, served, read-only, not itself. */
export function stateToolCandidates<T extends StateToolLike>(tools: T[], tool: StateToolLike): T[] {
  return tools.filter((c) => c.name !== tool.name && c.status === "approved" && c.served && !c.removed_at
                             && readOnly(c));
}
