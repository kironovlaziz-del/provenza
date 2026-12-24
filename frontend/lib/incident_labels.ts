// What an agent incident is called. Most incident types name themselves
// (agent_incidents.types.<type>); the egress sensor's are one type,
// egress_violation, for everything it reported - a connection, a file
// change, a program, an attempt to get around it - so its kind
// (details.kind, sensor/internal/daemon/events.go) names it instead.

import type { TFunction } from "i18next";

/** The sensor's kinds, grouped by what a person needs to tell apart. */
const SENSOR_KIND_GROUP: Record<string, string> = {
  connect: "network", send: "network", socket: "network", packet: "network", family: "network",
  dns: "dns",
  ingress: "ingress",
  write: "write",
  exec: "exec",
  secret_read: "secret_read",
  file_write: "protected_write",
  control_socket: "control_socket",
  mount: "mount",
  protected_path: "protected_path",
  trap: "trap",
  cgroup_write: "escape", bpffs_write: "escape", bpf: "escape",
  signal_sensor: "escape", trace_sensor: "escape", kernel_load: "escape",
};

export const SENSOR_INCIDENT = "egress_violation";

/** Every kind this console names (a test holds it to the sensor's). */
export function sensorKinds(): string[] {
  return Object.keys(SENSOR_KIND_GROUP);
}

/** The group of a sensor kind, or undefined for one this console does not know. */
export function sensorKindGroup(kind: unknown): string | undefined {
  return typeof kind === "string" ? SENSOR_KIND_GROUP[kind] : undefined;
}

/** Why the sensor had an agent quarantined: what it did and where. Only an
 * attempt to get around the sensor is called one - touching a trap or a
 * secret is not. */
export function sensorQuarantineReason(t: TFunction, kind: string | null | undefined, path: string | null | undefined): string {
  const group = sensorKindGroup(kind);
  if (!group || group === "escape") return t("behavior.why_sensor", { kind: kind ?? "", path: path ? ` ${path}` : "" });
  const what = t(`agent_incidents.sensor_kinds.${group}`);
  return path ? `${what}: ${path}` : what;
}

export function humanizeType(type: string): string {
  return type.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());
}

/** The label of an incident type (the filter's, and the fallback). */
export function incidentTypeLabel(t: TFunction, type: string): string {
  return t(`agent_incidents.types.${type}`, { defaultValue: humanizeType(type) });
}

/** The title of one incident: by its kind for the sensor's, else by its type. */
export function agentIncidentLabel(
  t: TFunction,
  type: string | null | undefined,
  details?: Record<string, unknown> | null,
): string | undefined {
  if (!type) return undefined;
  if (type === SENSOR_INCIDENT) {
    const group = sensorKindGroup(details?.kind);
    if (group) return t(`agent_incidents.sensor_kinds.${group}`);
  }
  return incidentTypeLabel(t, type);
}

/** The sensor incident's own facts, in the order a person reads them. */
export function sensorIncidentFacts(details: Record<string, unknown> | null | undefined): string[] {
  const d = details || {};
  const out: string[] = [];
  const dst = typeof d.dst_name === "string" && d.dst_name ? d.dst_name : (typeof d.dst_ip === "string" ? d.dst_ip : "");
  if (dst) out.push(d.dst_port ? `${dst}:${d.dst_port}` : dst);
  if (typeof d.comm === "string" && d.comm) out.push(d.comm);
  const host = d.sensor_name ?? d.hostname;
  if (typeof host === "string" && host) out.push(host);
  if (typeof d.count === "number" && d.count > 1) out.push(`×${d.count}`);
  return out;
}
