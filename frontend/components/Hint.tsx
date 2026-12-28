"use client";

// The text that explains a page or a panel: what it is, in one sentence, and
// the rest on request. A short text is shown whole. Do not use it for a text
// with a warning or steps in it: those are always in view.

import React, { useState } from "react";
import { useTranslation } from "react-i18next";

/** A shorter text is not worth a click. */
const WHOLE = 200;

/** The first sentence and what follows it; nothing follows in a short text. */
export function splitHint(text: string): [string, string] {
  if (text.length <= WHOLE) return [text, ""];
  // "e.g. google" and "v1.3.0" are not the end of a sentence
  const m = /^(.{30,}?[.!?])\s+(?=[\p{Lu}"\u201c])/u.exec(text);
  return m ? [m[1], text.slice(m[0].length)] : [text, ""];
}

export function Hint({ text, className = "u-mb-16" }: { text: string; className?: string }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [lead, rest] = splitHint(text);
  return (
    <p className={`hint-text ${className}`}>
      {lead}{rest && <>
        {open && <> {rest}</>}{" "}
        <button type="button" className="link-button hint-more" aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? t("common.show_less") : t("common.learn_more")}
        </button>
      </>}
    </p>
  );
}
