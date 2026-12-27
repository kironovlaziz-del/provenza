"use client";

// Places in the console where a module can show a section of its own
// (docs/modules.md, "Console sections"). A part is shown only when it was
// built into this console and the server says its module is on; without one a
// slot renders nothing and asks the server nothing. An error in a part stays
// in the part: the page around it goes on.

import React, { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { KeyStatusT } from "@/lib/audit_api";
import type { KillEventT, LiftWayT } from "@/lib/kill_switch_api";
import { activeModules } from "@/lib/modules_api";
import type { TeamT } from "@/lib/teams_api";
import { installedParts } from "./installed";

/** What each slot tells its parts (who is signed in: useAuth). */
export interface SlotProps {
  /** The Runtime page, after the workloads. */
  runtime: object;
  /** An agent's page, after its network, files and programs. */
  agent: { agentId: number };
  /** The Compliance page, after the reports; `generatedAt` changes whenever the page evaluated again. */
  compliance: { generatedAt: string };
  /** The Audit Log page, under the organization's audit key. */
  "audit-key": { keys: KeyStatusT; onChange: () => void };
  /** The Kill Switch page, after the stops in force; `events` is a new list whenever the page read them again. */
  "kill-switch": { events: KillEventT[]; onChange: () => void };
  /** The Teams & Roles page, between the teams and the role templates. */
  teams: { teams: TeamT[]; onChange: () => void };
  /** The form that lifts a stop, above its button: a part may lift it in a way of its own (null: Provenza's). */
  "stop-lift": { stop: KillEventT; setWay: (way: LiftWayT | null) => void };
}
export type SlotName = keyof SlotProps;

export type ModulePart = {
  [S in SlotName]: { module: string; slot: S; component: React.ComponentType<SlotProps[S]> };
}[SlotName];

class PartBoundary extends React.Component<{ message: string; children: React.ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    return this.state.failed ? <p className="error-text" role="alert">{this.props.message}</p> : this.props.children;
  }
}

function ActiveParts({ parts, props }: { parts: ModulePart[]; props: object }) {
  const { t } = useTranslation();
  const [on, setOn] = useState<string[]>([]);
  useEffect(() => {
    let live = true;
    // a role that may not ask, or a server that does not answer: no parts
    activeModules().then((names) => { if (live) setOn(names); }, () => {});
    return () => { live = false; };
  }, []);
  return (
    <>
      {parts.filter((p) => on.includes(p.module)).map((p) => {
        const Part = p.component as React.ComponentType<object>;
        return (
          <PartBoundary key={p.module} message={t("modules.part_failed", { module: p.module })}>
            <Part {...props} />
          </PartBoundary>
        );
      })}
    </>
  );
}

export function ModuleSlot<S extends SlotName>({ name, ...props }: { name: S } & SlotProps[S]) {
  const parts = installedParts.filter((p) => p.slot === name);
  return parts.length === 0 ? null : <ActiveParts parts={parts} props={props} />;
}
