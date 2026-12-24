import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { TFunction } from "i18next";
import i18n from "@/lib/i18n";
import en from "../locales/en.json";
import uz from "../locales/uz.json";
import {
  agentIncidentLabel, humanizeType, sensorIncidentFacts, sensorKindGroup, sensorKinds, sensorQuarantineReason,
} from "../lib/incident_labels";

// a t() that reads the English file, as i18next would
const t = ((key: string, opts?: { defaultValue?: string }) => {
  let v: unknown = en;
  for (const part of key.split(".")) v = (v as Record<string, unknown> | undefined)?.[part];
  return typeof v === "string" ? v : (opts?.defaultValue ?? key);
}) as unknown as TFunction;

describe("agent incident titles", () => {
  it("names a sensor incident by its kind", () => {
    expect(agentIncidentLabel(t, "egress_violation", { kind: "secret_read" })).toBe("Attempt to read a protected secret");
    expect(agentIncidentLabel(t, "egress_violation", { kind: "write" })).toBe("File change outside the allowed directories");
    expect(agentIncidentLabel(t, "egress_violation", { kind: "exec" })).toBe("Program not on the agent's list");
    expect(agentIncidentLabel(t, "egress_violation", { kind: "connect" })).toBe("Network connection outside the agent's rules");
    expect(agentIncidentLabel(t, "egress_violation", { kind: "kernel_load" })).toBe("Attempt to get around the sensor");
  });

  it("falls back to the type for a kind it does not know, and to words for a type", () => {
    expect(agentIncidentLabel(t, "egress_violation", { kind: "something_new" })).toBe("Egress sensor: outside the agent's rules");
    expect(agentIncidentLabel(t, "egress_violation", null)).toBe("Egress sensor: outside the agent's rules");
    expect(agentIncidentLabel(t, "policy_violation", { kind: "write" })).toBe("Policy violation");
    expect(agentIncidentLabel(t, "brand_new_type")).toBe("Brand new type");
    expect(agentIncidentLabel(t, null)).toBeUndefined();
    expect(humanizeType("a_b")).toBe("A b");
  });

  it("knows every kind the sensor sends", () => {
    const go = readFileSync("../sensor/internal/daemon/events.go", "utf8");
    const fn = go.match(/^func kindName\([\s\S]*?^}/m);
    expect(fn).not.toBeNull();
    const sent = [...fn![0].matchAll(/return "([^"]+)"/g)].map((m) => m[1]).filter((k) => k !== "unknown");
    expect(sent.length).toBeGreaterThan(0);
    expect(sent.filter((k) => !sensorKindGroup(k))).toEqual([]);
    expect(sensorKinds().filter((k) => !sent.includes(k))).toEqual([]);
  });

  it("has every title in both languages", () => {
    const groups = new Set(sensorKinds().map((k) => sensorKindGroup(k)!));
    for (const lang of [en, uz]) {
      const ai = lang.agent_incidents as { sensor_kinds: Record<string, string>; types: Record<string, string> };
      for (const g of groups) expect(ai.sensor_kinds[g]).toBeTruthy();
      expect(ai.types.egress_violation).toBeTruthy();
    }
  });

  it("says why the sensor had an agent quarantined, and calls only an escape an escape", () => {
    expect(sensorQuarantineReason(i18n.t, "trap", "/srv/bait.txt")).toBe("Touched a trap: /srv/bait.txt");
    expect(sensorQuarantineReason(i18n.t, "secret_read", null)).toBe("Attempt to read a protected secret");
    expect(sensorQuarantineReason(i18n.t, "signal_sensor", null)).toBe("tried to get away from the egress sensor: signal_sensor");
    expect(sensorQuarantineReason(i18n.t, "new_kind", "/x")).toContain("new_kind /x");
  });

  it("shows where and what, not the sensor's ids", () => {
    expect(sensorIncidentFacts({
      sensor_id: 3, sensor_name: "sympathetic-lime", workload_id: 107, kind: "secret_read",
      dst_name: "/home/e2ehome/.ssh/id_test", comm: "cat", count: 1,
    })).toEqual(["/home/e2ehome/.ssh/id_test", "cat", "sympathetic-lime"]);
    expect(sensorIncidentFacts({ dst_ip: "192.0.2.1", dst_port: 80, comm: "curl", count: 3 }))
      .toEqual(["192.0.2.1:80", "curl", "×3"]);
    expect(sensorIncidentFacts(null)).toEqual([]);
  });
});
