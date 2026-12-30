// Property tests (fast-check): the pure pieces of the console that turn what a
// person types into what the server stores, checked over generated input rather
// than a few examples - a round trip that loses or changes something is the bug
// these find.
import * as fc from "fast-check";
import { describe, expect, it } from "vitest";
import { argRowFromRule, argRuleFromRow, ARG_OPS, type ArgRule } from "@/components/ArgumentRulesEditor";
import { reveal } from "@/lib/hidden_text";
import { b64url, fromB64url } from "@/lib/signing";
import { originOf, placeholders, pointerProblem, sameOrigin, stateToolCandidates, stateUrlProblem } from "@/lib/state_source";
import { namesNobody, taskFromRow, taskFromRule } from "@/lib/task_from";
import { splitNames } from "@/lib/tool_names";

const RUNS = { numRuns: 300 };
// a word that survives being typed into a comma-separated field
const word = fc.stringMatching(/^[a-z0-9_.*@-]{1,20}$/);
// "xn--" starts an encoded name; a random one is no valid host
const host = fc.stringMatching(/^[a-z][a-z0-9-]{0,15}(\.[a-z]{2,6}){1,2}$/).filter((h) => !h.split(".").some((l) => l.startsWith("xn--")));
const name = fc.stringMatching(/^[a-z_][a-z0-9_]{0,15}$/);

describe("base64url", () => {
  it("gives back the bytes it was given, in the URL-safe alphabet", () => {
    fc.assert(fc.property(fc.uint8Array({ maxLength: 200 }), (bytes) => {
      const text = b64url(bytes);
      expect(text).toMatch(/^[A-Za-z0-9_-]*$/);
      expect(new Uint8Array(fromB64url(text))).toEqual(bytes);
    }), RUNS);
  });
});

describe("revealing hidden text", () => {
  it("leaves visible text as it is", () => {
    fc.assert(fc.property(fc.stringMatching(/^[ -~\u00c0-\u024f\u0400-\u04ff]*$/), (s) => {
      expect(reveal(s)).toBe(s);
    }), RUNS);
  });

  it("shows every invisible character it hides and spells tag text out", () => {
    fc.assert(fc.property(fc.stringMatching(/^[a-z ]{0,10}$/), fc.stringMatching(/^[a-z]{1,10}$/), (seen, secret) => {
      const tags = [...secret].map((c) => String.fromCodePoint(0xe0000 + c.codePointAt(0)!)).join("");
      const out = reveal(seen + tags + "\u200b");
      expect(out).toBe(`${seen}⟦hidden: ${secret}⟧⟦U+200B⟧`);
    }), RUNS);
  });
});

describe("tool names", () => {
  it("splitting a joined list gives the list back", () => {
    fc.assert(fc.property(fc.array(word, { maxLength: 10 }), (names) => {
      expect(splitNames(names.join(" , "))).toEqual(names);
    }), RUNS);
  });
});

describe("argument rules", () => {
  const rule: fc.Arbitrary<ArgRule> = fc.record({
    tool: word, arg: name,
    op: fc.constantFrom(...ARG_OPS.filter((o) => !["in", "not_in", "starts_with", "domain_in", "max", "min",
                                                     "max_length", "equals"].includes(o))),
    value: fc.stringMatching(/^[a-z][a-z0-9 .]{0,19}$/).map((s) => s.trim()).filter((s) => s.length > 0),
    effect: fc.constantFrom("deny" as const, "require_approval" as const),
  });
  const listRule: fc.Arbitrary<ArgRule> = fc.record({
    tool: word, arg: name, op: fc.constantFrom("in" as const, "not_in" as const, "starts_with" as const, "domain_in" as const),
    value: fc.array(word, { minLength: 1, maxLength: 5 }),
    effect: fc.constantFrom("deny" as const, "require_approval" as const),
  });
  const numberRule: fc.Arbitrary<ArgRule> = fc.record({
    tool: word, arg: name, op: fc.constantFrom("max" as const, "min" as const, "max_length" as const),
    value: fc.integer({ min: -1_000_000, max: 1_000_000 }),
    effect: fc.constantFrom("deny" as const, "require_approval" as const),
  });

  it("a rule shown in the form and saved again is the same rule", () => {
    fc.assert(fc.property(fc.oneof(rule, listRule, numberRule), (r) => {
      expect(argRuleFromRow(argRowFromRule(r)!)).toEqual(r);
    }), RUNS);
  });
});

describe("task_from rules", () => {
  const roles = fc.subarray(["admin", "approver"]);
  const emails = fc.array(fc.tuple(name, host).map(([u, h]) => `${u}@${h}`), { maxLength: 4 });

  it("a stored rule shown and saved again is the same rule", () => {
    fc.assert(fc.property(fc.array(word, { minLength: 1, maxLength: 5 }), roles, emails,
                          fc.constantFrom("deny" as const, "approval" as const), (tool_patterns, rs, es, effect) => {
      const stored = { tool_patterns, roles: [...new Set(rs)], emails: [...new Set(es)], effect };
      expect(taskFromRule(taskFromRow(stored))).toEqual(stored);
    }), RUNS);
  });

  it("e-mail addresses are compared without case, and named once", () => {
    fc.assert(fc.property(emails.filter((e) => e.length > 0), (es) => {
      const shouted = [...es, ...es].map((e) => e.toUpperCase()).join(", ");
      const rule = taskFromRule({ patterns: "payments.*", roles: [], emails: shouted, effect: "deny" })!;
      expect(rule.emails).toEqual([...new Set(es)]);
    }), RUNS);
  });

  it("a row that names no tool saves nothing, and anything malformed reads as empty", () => {
    fc.assert(fc.property(fc.anything(), (junk) => {
      const row = taskFromRow(junk);
      expect(typeof row.patterns).toBe("string");
      expect(["deny", "approval"]).toContain(row.effect);
      if (!row.patterns) expect(taskFromRule(row)).toBeNull();
    }), RUNS);
    fc.assert(fc.property(fc.array(word, { minLength: 1, maxLength: 3 }), (ps) => {
      expect(namesNobody({ patterns: ps.join(","), roles: [], emails: " , ", effect: "deny" })).toBe(true);
      expect(namesNobody({ patterns: ps.join(","), roles: ["admin"], emails: "", effect: "deny" })).toBe(false);
    }), RUNS);
  });
});

describe("where the state is read", () => {
  const scheme = fc.constantFrom("https", "http");
  const path = fc.array(fc.oneof(name, name.map((n) => `{${n}}`)), { maxLength: 4 }).map((p) => "/" + p.join("/"));

  it("a URL on the tool's own scheme, host and port is the same origin; another host is not", () => {
    fc.assert(fc.property(scheme, host, host, path, path, (sc, a, b, p, q) => {
      expect(sameOrigin(`${sc}://${a}${p}`, `${sc}://${a}${q}`)).toBe(true);
      expect(sameOrigin(`${sc}://${a}${p}`, `${sc}://${a}:8443${q}`)).toBe(false);
      if (a !== b) expect(sameOrigin(`${sc}://${a}${p}`, `${sc}://${b}${q}`)).toBe(false);
      expect(originOf(`ftp://${a}${p}`)).toBeNull();
    }), RUNS);
  });

  it("a state URL is accepted exactly when its placeholders are declared", () => {
    fc.assert(fc.property(host, fc.array(name, { maxLength: 4 }), fc.array(name, { maxLength: 4 }), (h, used, declared) => {
      const url = `https://${h}/x/` + used.map((u) => `{${u}}`).join("/");
      const schema = { type: "object", properties: Object.fromEntries(declared.map((d) => [d, {}])) };
      const ok = used.every((u) => declared.includes(u));
      expect(placeholders(url)).toEqual(used);
      expect(stateUrlProblem(url, `https://${h}/tool`, schema)).toBe(ok ? null : "state_placeholder");
      expect(stateUrlProblem(url, `https://${h}/tool`, null)).toBeNull();
      expect(stateUrlProblem(url, `https://other-${h}/tool`, schema)).toBe("state_other_origin");
    }), RUNS);
  });

  it("a pointer starts with / and is short", () => {
    fc.assert(fc.property(fc.string({ maxLength: 250 }), (p) => {
      const ok = p === "" || (p.startsWith("/") && p.length <= 200);
      expect(pointerProblem(p) === null).toBe(ok);
    }), RUNS);
  });

  it("only another approved, served, read-only tool can read a tool's state", () => {
    const tool = fc.record({
      name, status: fc.constantFrom("approved", "pending", "drifted", "blocked"), served: fc.boolean(),
      removed_at: fc.constantFrom(null, "2026-12-01T00:00:00Z"),
      definition: fc.oneof(fc.constant({}), fc.record({ annotations: fc.record({ readOnlyHint: fc.constantFrom(true, false, "true") }) })),
    });
    fc.assert(fc.property(fc.array(tool, { maxLength: 8 }), tool, (tools, target) => {
      for (const c of stateToolCandidates(tools, target)) {
        expect(c.name).not.toBe(target.name);
        expect(c.status === "approved" && c.served && !c.removed_at).toBe(true);
        expect((c.definition as { annotations?: { readOnlyHint?: unknown } }).annotations?.readOnlyHint).toBe(true);
      }
    }), RUNS);
  });
});
