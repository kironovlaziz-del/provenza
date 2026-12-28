// The console's theme, kept in this browser. Dark is the default.

export type Theme = "dark" | "light";

export const THEME_KEY = "pvz.theme";

export function loadTheme(): Theme {
  try {
    const raw = window.localStorage.getItem(THEME_KEY);
    return raw && JSON.parse(raw) === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
}

export function applyTheme(theme: Theme) {
  document.documentElement.setAttribute("data-theme", theme);
}
