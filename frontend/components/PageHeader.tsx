"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import React, { useState } from "react";
import { useTranslation } from "react-i18next";
import { useAuth } from "@/lib/auth";
import { useConsoleMode } from "@/lib/console_mode";
import { pageMatches, sectionOf } from "@/lib/navigation";

/** The page title, its actions, and - when the page's section has several
 *  pages the user may open - those pages as tabs (lib/navigation.ts, in the
 *  console's mode: a page simple mode does not show has no tabs). Pages
 *  for occasional use sit behind "More"; the one open now shows as a tab. */
export function PageHeader({
  title,
  parent,
  actions,
}: {
  title: string;
  /** The list this page's subject belongs to, shown before the title. */
  parent?: { href: string; label: string };
  actions?: React.ReactNode;
}) {
  const { t } = useTranslation();
  const pathname = usePathname();
  const { user } = useAuth();
  const [mode] = useConsoleMode();
  const section = sectionOf(pathname, user?.role, !!user?.is_operator, mode);
  const [showMore, setShowMore] = useState(false);
  const pages = section?.pages ?? [];
  // a hub (Settings, Help) lists its pages on its first page: the others link back to it
  const hub = section?.hub ? section.pages[0] : undefined;
  const inHub = !!hub && pathname !== hub.href;
  const main = hub ? [] : pages.filter((p) => !p.more || pageMatches(p.href, pathname));
  const more = hub ? [] : pages.filter((p) => p.more && !pageMatches(p.href, pathname));
  return (
    <>
      <div className="topbar">
        <h1>
          {inHub && hub && (
            <><Link href={hub.href} className="topbar-crumb">{t(hub.labelKey)}</Link><span className="topbar-sep">/</span></>
          )}
          {parent && (
            <><Link href={parent.href} className="topbar-crumb">{parent.label}</Link><span className="topbar-sep">/</span></>
          )}
          {title}
        </h1>
        {actions && <div style={{ display: "flex", gap: 8 }}>{actions}</div>}
      </div>
      {section && (main.length > 1 || more.length > 0) && (
        <nav className="section-tabs" aria-label={t(section.labelKey)}>
          {main.map((p) => (
            <Link key={p.href} href={p.href} className={`section-tab${pageMatches(p.href, pathname) ? " active" : ""}`}>
              {t(p.labelKey)}
            </Link>
          ))}
          {more.length > 0 && (
            <button type="button" className="section-tab section-more" aria-expanded={showMore}
              onClick={() => setShowMore((v) => !v)}>
              {t("sidebar.more", "More")} {showMore ? "▴" : "▾"}
            </button>
          )}
        </nav>
      )}
      {section && showMore && more.length > 0 && (
        <nav className="more-pages" aria-label={t("sidebar.more", "More")}>
          {Array.from(new Set(more.map((p) => p.group))).map((g) => (
            <div key={g ?? ""} role="group" aria-label={g && t(`nav.more.${g}`)}>
              {g && <div className="more-title">{t(`nav.more.${g}`)}</div>}
              {more.filter((p) => p.group === g).map((p) => (
                <Link key={p.href} href={p.href} className="more-link">{t(p.labelKey)}</Link>
              ))}
            </div>
          ))}
        </nav>
      )}
    </>
  );
}
