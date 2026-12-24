// The modules the server runs (PROVENZA_MODULES, docs/modules.md).
import { api } from "./api";

let asked: Promise<string[]> | null = null;

/** Their names, asked once per page load; a failed question is asked again. */
export function activeModules(): Promise<string[]> {
  asked ??= api.get<{ modules: { name: string }[] }>("/system/modules")
    .then(({ data }) => data.modules.map((m) => m.name))
    .catch((e) => { asked = null; throw e; });
  return asked;
}
