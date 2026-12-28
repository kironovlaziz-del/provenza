"use client";

// An empty table says what will be in it and how it gets there, with a link to
// the page where that is done if the person may open it.

import Link from "next/link";
import React from "react";
import { useAuth } from "@/lib/auth";
import { canOpen } from "@/lib/navigation";

export function EmptyRow({ cols, title, hint, action }: {
  cols: number;
  title: string;
  hint?: string;
  action?: { href: string; label: string };
}) {
  const { user } = useAuth();
  return (
    <tr className="empty-row">
      <td colSpan={cols}>
        <div className="empty-title">{title}</div>
        {hint && <div className="empty-hint">{hint}</div>}
        {action && canOpen(action.href, user?.role, !!user?.is_operator) && (
          <Link href={action.href} className="btn btn-sm">{action.label}</Link>
        )}
      </td>
    </tr>
  );
}
