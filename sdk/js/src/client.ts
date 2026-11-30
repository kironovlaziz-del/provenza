// Copyright (c) 2026 Laziz Kironov
// Licensed under the Apache License, Version 2.0.
// Part of Provenza — https://github.com/kironovlaziz-del/provenza

/**
 * HTTP to a Provenza server (the global fetch, or one you pass in).
 *
 *   network error, timeout, HTTP 5xx  -> ProvenzaUnavailable (fail-closed: nothing ran)
 *   HTTP 4xx                          -> ProvenzaRequestError
 *
 * Redirects are not followed: the agent key is never re-sent elsewhere.
 *
 * With OpenTelemetry in the agent (@opentelemetry/api installed and a span
 * active), each request carries that span's W3C traceparent, so Provenza puts
 * the check and the recorded action inside the agent's own trace. Only
 * traceparent: never tracestate or baggage. Correlation only, not part of any
 * decision or signature.
 */

import { ProvenzaRequestError, ProvenzaUnavailable } from "./errors.js";
import { trimEnd } from "./text.js";

export type Fetch = typeof fetch;
const API = "/api/v1";

// @opentelemetry/api, once looked for: null when it is not installed. An
// optional peer: imported by a name TypeScript does not resolve.
const OTEL_API: string = "@opentelemetry/api";
let otel: Promise<any | null> | undefined;

function otelApi(): Promise<any | null> {
  otel ??= import(OTEL_API).then((m) => m?.trace && m?.context ? m : null, () => null);
  return otel;
}

const HEX32 = /^[0-9a-f]{32}$/, HEX16 = /^[0-9a-f]{16}$/;

/** {traceparent} for the current OpenTelemetry span, or {} without
 *  @opentelemetry/api or without a valid span. Always the W3C format,
 *  whatever propagator the application set globally. */
export async function traceHeaders(): Promise<Record<string, string>> {
  const api = await otelApi();
  if (!api) return {};
  try {
    const sc = api.trace.getSpanContext(api.context.active());
    if (!sc || !HEX32.test(sc.traceId) || !HEX16.test(sc.spanId)) return {};
    if (/^0+$/.test(sc.traceId) || /^0+$/.test(sc.spanId)) return {};
    return { traceparent: `00-${sc.traceId}-${sc.spanId}-${(sc.traceFlags & 1) ? "01" : "00"}` };
  } catch {
    return {};      // correlation must never fail a request
  }
}

export class Client {
  readonly serverUrl: string;

  /** api: "/api/v1" for Provenza; "" for an egress proxy's own paths (/_tools/...). */
  constructor(serverUrl: string, readonly apiKey: string | null = null,
              private readonly timeoutMs = 10_000, private readonly fetchImpl: Fetch = fetch,
              private readonly api: string = API) {
    if (!/^https?:\/\//.test(serverUrl)) throw new TypeError("serverUrl must start with https:// (or http:// for a local server)");
    this.serverUrl = trimEnd(serverUrl, "/");
  }

  private headers(authenticated: boolean): Record<string, string> {
    const h: Record<string, string> = { "user-agent": "provenza-js", accept: "application/json" };
    if (authenticated) {
      if (!this.apiKey) throw new ProvenzaRequestError(401, "this agent has no API key");
      h["x-agent-key"] = this.apiKey;
    }
    return h;
  }

  /** sign: headers over the exact body bytes (the agent's signed request for an egress proxy). */
  async request(method: "GET" | "POST", path: string, body?: unknown, authenticated = true,
                sign?: (raw: Buffer) => Record<string, string>): Promise<any> {
    const headers = { ...await traceHeaders(), ...this.headers(authenticated) };
    if (body !== undefined) headers["content-type"] = "application/json";
    const text0 = body === undefined ? undefined : JSON.stringify(body);
    if (sign && text0 !== undefined) Object.assign(headers, sign(Buffer.from(text0, "utf8")));
    let resp: Response;
    try {
      resp = await this.fetchImpl(this.serverUrl + this.api + path, {
        method, headers, body: text0,
        redirect: "manual", signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (exc) {
      throw new ProvenzaUnavailable(`${path}: ${(exc as Error).name}: ${(exc as Error).message}`);
    }
    const text = await resp.text();
    if (resp.status >= 500 || (resp.status >= 300 && resp.status < 400)) {
      throw new ProvenzaUnavailable(`${path}: HTTP ${resp.status}`);
    }
    let data: any = null;
    if (text) {
      try { data = JSON.parse(text); } catch { if (resp.ok) throw new ProvenzaUnavailable(`${path}: not JSON`); data = text; }
    }
    if (resp.status >= 400) throw new ProvenzaRequestError(resp.status, data?.detail ?? data, path);
    return data;
  }

  post(path: string, body: unknown, authenticated = true,
       sign?: (raw: Buffer) => Record<string, string>): Promise<any> {
    return this.request("POST", path, body, authenticated, sign);
  }

  get(path: string): Promise<any> {
    return this.request("GET", path);
  }
}
