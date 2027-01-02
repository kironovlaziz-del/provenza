// What the browser extension reports (extension/background/service-worker.js):
// one visit per service in half an hour, nothing lost, nothing sent twice.
// The worker runs in a small copy of the browser's API; a new worker on the
// same storage is what Chrome does after half a minute without work.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import vm from "node:vm";
import { beforeEach, describe, expect, it } from "vitest";

const EXT = join(__dirname, "..", "..", "extension");
type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any
const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));
const MINUTE = 60_000;

let store: Record<"local" | "managed", Any>;
let clock: number;
let server: { sent: Any[]; answer: number | "offline"; slow: number };
let rules: Any[];

function worker() {
  const on: Record<string, Any> = {};
  const event = (name: string) => ({ addListener: (f: Any) => { on[name] = f; } });
  const area = (name: "local" | "managed") => ({
    get: async (keys: string | string[]) => {
      await tick();
      return structuredClone(Object.fromEntries([keys].flat().filter((k) => k in store[name]).map((k) => [k, store[name][k]])));
    },
    set: async (o: Any) => { await tick(); Object.assign(store[name], structuredClone(o)); },
  });
  const chrome = {
    storage: { local: area("local"), managed: area("managed"), onChanged: event("changed") },
    tabs: { onUpdated: event("updated"), onRemoved: event("removed") },
    runtime: { onMessage: event("message"), onInstalled: event("installed"), onStartup: event("startup"), getURL: (x: string) => `ext://${x}` },
    alarms: { onAlarm: event("alarm"), create: async () => {} },
    declarativeNetRequest: { getDynamicRules: async () => rules, updateDynamicRules: async (u: Any) => { rules = u.addRules; } },
    scripting: { unregisterContentScripts: async () => {}, registerContentScripts: async () => {} },
  };
  class Clock extends Date {
    constructor(at?: number) { super(at ?? clock); }
    static now() { return clock; }
  }
  const context: Any = vm.createContext({
    chrome, crypto, URL, console, Date: Clock, setTimeout: () => 1, clearTimeout: () => {},
    fetch: async (_url: string, req: Any) => {
      const { events } = JSON.parse(req.body);
      await tick(server.slow);
      if (server.answer === "offline") throw new Error("offline");
      if (server.answer === 200) server.sent.push(...events);
      return { ok: server.answer === 200, status: server.answer };
    },
    importScripts: () => vm.runInContext(readFileSync(join(EXT, "shared", "domains.js"), "utf8"), context),
  });
  vm.runInContext(readFileSync(join(EXT, "background", "service-worker.js"), "utf8"), context);
  return {
    open: (host: string, tab = 1) => on.updated(tab, { status: "complete" }, { url: `https://${host}/c/1?q=secret` }),
    blocked: (domain: string) => new Promise((r) => on.message({ action: "blocked_visit", domain }, { url: "ext://blocked/x" }, r)),
    send: async () => { on.alarm({ name: "flush" }); await tick(server.slow + 60); },
    apply: (domains: Any[]) => context.applyCatalog(domains),
  };
}
const queued = () => (store.local.queue ?? []).map((e: Any) => e.domain);
const entry = (domain: string, status = "unknown") => ({ domain, name: domain, category: "general_assistant", status });

beforeEach(() => {
  clock = Date.UTC(2027, 0, 2, 9);
  rules = [];
  server = { sent: [], answer: 200, slow: 0 };
  store = {
    managed: {},
    local: {
      agentId: "b1", ingestionKey: "k", apiUrl: "https://p.example/api/v1/shadow-ai/ingest",
      catalog: { version: "1", domains: [entry("deepseek.com"), entry("grok.com"), entry("kimi.com", "blocked")] },
    },
  };
});

describe("the extension's visits", () => {
  it("counts a refresh, another tab and a subdomain as one visit, also after Chrome stopped the worker", async () => {
    const first = worker();
    await first.open("deepseek.com");
    await first.open("deepseek.com");
    await first.open("www.deepseek.com", 2);
    await worker().open("deepseek.com");
    expect(queued()).toEqual(["deepseek.com"]);
    expect(JSON.stringify(store.local.queue)).not.toContain("secret");
  });

  it("counts again after half an hour, and another service at once", async () => {
    const w = worker();
    await w.open("deepseek.com");
    await w.open("grok.com");
    clock += 29 * MINUTE;
    await w.open("deepseek.com");
    expect(queued()).toEqual(["deepseek.com", "grok.com"]);
    clock += MINUTE;
    await w.open("deepseek.com");
    expect(queued()).toEqual(["deepseek.com", "grok.com", "deepseek.com"]);
    clock -= 24 * 60 * MINUTE; // the clock was set back: not silent for a day
    await w.open("deepseek.com");
    expect(queued()).toHaveLength(4);
  });

  it("keeps an attempt to open a blocked service apart, and each person", async () => {
    await worker().blocked("kimi.com");
    await worker().blocked("kimi.com");
    expect(store.local.queue.map((e: Any) => e.action_taken)).toEqual(["blocked"]);
    store.managed.userEmail = "anna@corp.example";
    await worker().blocked("kimi.com");
    expect(store.local.queue.map((e: Any) => e.user_id)).toEqual([undefined, "anna@corp.example"]);
  });

  it("keeps every visit when several tabs open at once", async () => {
    store.local.catalog.domains = ["a.ai", "b.ai", "c.ai", "d.ai", "e.ai"].map((d) => entry(d));
    const w = worker();
    await Promise.all(["a.ai", "b.ai", "c.ai", "d.ai", "e.ai"].map((d, i) => w.open(d, i)));
    expect(queued().sort()).toEqual(["a.ai", "b.ai", "c.ai", "d.ai", "e.ai"]);
  });

  it("sends each visit once, and keeps one that comes while it sends", async () => {
    const w = worker();
    await w.open("deepseek.com");
    server.slow = 40;
    const sending = Promise.all([w.send(), w.send()]);
    await tick(15);
    await w.open("grok.com");
    await sending;
    await w.send();
    expect(server.sent.map((e) => e.domain)).toEqual(["deepseek.com", "grok.com"]);
    expect(queued()).toEqual([]);
  });

  it("keeps the visits until the server takes them", async () => {
    const w = worker();
    await w.open("deepseek.com");
    for (const answer of ["offline", 503, 429] as const) {
      server.answer = answer;
      await w.send();
      expect(queued()).toEqual(["deepseek.com"]);
    }
    server.answer = 200;
    await worker().send();
    expect(server.sent).toHaveLength(1);
    expect(queued()).toEqual([]);
  });
});

describe("a blocked domain's rule", () => {
  it("leaves a service under it that was decided otherwise open", async () => {
    await worker().apply([entry("deepseek.com", "blocked"), entry("chat.deepseek.com", "allowed"), entry("grok.com")]);
    expect(rules.map((r) => r.condition)).toEqual([
      { requestDomains: ["deepseek.com"], excludedRequestDomains: ["chat.deepseek.com"], resourceTypes: ["main_frame"] },
    ]);
  });
});
