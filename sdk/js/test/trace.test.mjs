// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

// The agent's OpenTelemetry trace context goes with every request to Provenza:
// the W3C traceparent of the current span, never tracestate or baggage, and
// nothing without a span.

import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, describe, before } from "node:test";

import { context, propagation, trace, TraceFlags, createTraceState } from "@opentelemetry/api";
import { AsyncLocalStorageContextManager } from "@opentelemetry/context-async-hooks";

import { Agent } from "../dist/index.js";
import { traceHeaders } from "../dist/client.js";
import { FakeProvenza, SERVER } from "./fake-server.mjs";

const TRACE = "4bf92f3577b34da6a3ce929d0e0e4736", SPAN = "00f067aa0ba902b7";
const TRACEPARENT = `00-${TRACE}-${SPAN}-01`;

function inSpan(fn, flags = TraceFlags.SAMPLED) {
  let ctx = trace.setSpanContext(context.active(), { traceId: TRACE, spanId: SPAN, traceFlags: flags,
                                                     traceState: createTraceState("vendor=secret-state") });
  ctx = propagation.setBaggage(ctx, propagation.createBaggage({ user: { value: "jane.doe@example.com" } }));
  return context.with(ctx, fn);
}

function seeing(server) {
  const headers = [];
  const fetch = async (url, init = {}) => {
    headers.push(Object.fromEntries(Object.entries(init.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])));
    return server.fetch(url, init);
  };
  return { headers, fetch };
}

describe("trace context", () => {
  before(() => context.setGlobalContextManager(new AsyncLocalStorageContextManager().enable()));

  test("follows the current span, and only traceparent", async () => {
    assert.deepEqual(await traceHeaders(), {});
    assert.deepEqual(await inSpan(() => traceHeaders()), { traceparent: TRACEPARENT });
    assert.deepEqual(await inSpan(() => traceHeaders(), TraceFlags.NONE), { traceparent: `00-${TRACE}-${SPAN}-00` });
    assert.deepEqual(await traceHeaders(), {});
  });

  test("a governed call carries the agent's trace", async () => {
    const server = new FakeProvenza();
    const { headers, fetch } = seeing(server);
    const dir = mkdtempSync(join(tmpdir(), "provenza-js-"));
    try {
      const agent = await Agent.create({ name: "trace-bot", serverUrl: SERVER, enrollmentToken: "pvz_enr_" + "x".repeat(20),
                                         identityPath: join(dir, "id.json"), fetch });
      const read = agent.tool("db.read", async (q) => ({ rows: 1 }));
      headers.length = 0;
      assert.deepEqual(await inSpan(() => read({ q: "select 1" })), { rows: 1 });
      const governed = headers.filter((h) => "x-agent-key" in h);
      assert.ok(governed.length >= 2, "the check and the record");
      for (const h of governed) assert.equal(h.traceparent, TRACEPARENT);
      assert.ok(!headers.some((h) => "tracestate" in h || "baggage" in h));

      headers.length = 0;
      await read({ q: "select 2" });                                    // outside a span: none
      assert.ok(headers.length && !headers.some((h) => "traceparent" in h));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
