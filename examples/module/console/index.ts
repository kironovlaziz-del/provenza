// The console sections of the example module (docs/modules.md).
import i18n from "@/lib/i18n";
import type { ModulePart } from "../slots";
import { AgentNote } from "./AgentNote";

i18n.addResourceBundle("en", "translation", { example: {
  title: "Note", save: "Save", failed: "Could not load or save the note." } }, true, false);
i18n.addResourceBundle("uz", "translation", { example: {
  title: "Izoh", save: "Saqlash", failed: "Izohni yuklab yoki saqlab bo'lmadi." } }, true, false);

export const parts: ModulePart[] = [{ module: "example", slot: "agent", component: AgentNote }];
