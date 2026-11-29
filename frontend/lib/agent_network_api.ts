// An agent's own network, seen by the egress sensor (backend:
// app/api/agent_network.py; docs/egress-lockdown.md, "The agent's network").
import { api } from "./api";

export interface AgentNetworkWorkloadT {
  id: number;
  name: string;
  mode: "observe" | "alert" | "enforce";
  dns: "off" | "listed" | "any";
  enabled: boolean;
  isolated: boolean;
  egress_allow: { dest?: string; ports?: number[]; protocols?: string[] }[];
  /** the cgroups it governs as the agent (an attached service or container) */
  cgroup_patterns: string[];
  /** its own file and program rules: what it may change, what it may run */
  files_mode: RulesModeT;
  exec_mode: RulesModeT;
  write_allow: string[];
  exec_allow: string[];
}

export type RulesModeT = "off" | "observe" | "enforce";

/** a directory the agent changed, or a program it ran, outside its rules */
export interface AgentPathSeenT {
  path: string;
  count: number;
  last_at: string;
  blocked: boolean;
  /** a whole path; "…/x" (deeper than the sensor names) cannot be allowed */
  exact: boolean;
}

/** a systemd service or a container a sensor listed on its host */
export interface HostUnitT {
  kind: "service" | "container";
  name: string | null;
  runtime: "docker" | "podman" | null;
  id: string | null;
  cgroup: string;
  pattern: string;
  attached: boolean;
  /** the workload that governs it already, when another */
  taken_by: string | null;
}

export interface AgentHostT {
  sensor_id: number;
  sensor: string;
  hostname: string | null;
  units: HostUnitT[];
}

/** a host whose sensor runs the agent now */
export interface AgentNetworkRunningT {
  sensor_id: number;
  sensor: string;
  hostname: string | null;
  cgroups: number;
  processes: number;
  last_seen_at: string | null;
}

/** where the agent went: a name the sensor learned from its DNS, or an address */
export interface AgentDestinationT {
  dest: string;
  port: number | null;
  protocol: string | null;
  count: number;
  last_at: string;
  address: string | null;
  named: boolean;
  blocked: boolean;
}

export interface AgentNetworkT {
  agent_id: number;
  workload: AgentNetworkWorkloadT | null;
  running: AgentNetworkRunningT[];
  destinations: AgentDestinationT[];
  hosts: AgentHostT[];
  writes: AgentPathSeenT[];
  programs: AgentPathSeenT[];
}

export const getAgentNetwork = async (agentId: number) =>
  (await api.get<AgentNetworkT>(`/agents/${agentId}/network`)).data;

/** observe the network of an agent made before it was done by default */
export const observeAgentNetwork = async (agentId: number) =>
  (await api.post<AgentNetworkT>(`/agents/${agentId}/network`)).data;

/** allow these destinations and refuse the rest (the workload goes to enforce) */
export const enforceAgentNetwork = async (
  agentId: number, destinations: { dest: string; port: number | null; protocol: string | null }[],
) => (await api.post<AgentNetworkT>(`/agents/${agentId}/network/enforce`, { destinations })).data;

/** govern a service or container the sensor listed as this agent */
export const attachAgentUnit = async (agentId: number, sensorId: number, cgroup: string) =>
  (await api.post<AgentNetworkT>(`/agents/${agentId}/network/attach`, { sensor_id: sensorId, cgroup })).data;

/** no longer govern what this pattern matches as the agent */
export const detachAgentUnit = async (agentId: number, pattern: string) =>
  (await api.post<AgentNetworkT>(`/agents/${agentId}/network/detach`, { pattern })).data;

/** the agent's own file ("files": directories it may change) or program
 * ("exec": programs it may run) rules: observe, or allow exactly these and enforce */
export const setAgentRules = async (
  agentId: number, what: "files" | "exec", mode: RulesModeT, allow?: string[],
) => (await api.post<AgentNetworkT>(`/agents/${agentId}/network/rules`, { what, mode, allow })).data;
