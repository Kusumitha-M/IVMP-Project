// Day / Night theme: stored in localStorage, applied as <html data-theme>, exposed to charts as a JS palette
// (SVG presentation attributes cannot read CSS variables reliably, so charts take hex values from here).
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

const KEY = "ivmp_theme";
const ThemeCtx = createContext(null);

function initialTheme() {
  const attr = typeof document !== "undefined" && document.documentElement.getAttribute("data-theme");
  if (attr === "light" || attr === "dark") return attr;
  try {
    const t = localStorage.getItem(KEY);
    if (t === "light" || t === "dark") return t;
  } catch { /* storage unavailable */ }
  return typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

// Validated severity steps (see index.css header); the order Critical, High, Medium, Low is fixed.
const SEVERITY = {
  light: { Critical: "#a31414", High: "#d55c0b", Medium: "#dbb006", Low: "#2f6fe0" },
  dark: { Critical: "#c81e2a", High: "#f07c22", Medium: "#eed21a", Low: "#4d8dff" },
};

export const PALETTES = {
  light: {
    mode: "light",
    surface: "#ffffff", surface2: "#f8fafc", ink: "#0f172a", muted: "#475569", faint: "#64748b",
    grid: "#e9edf3", axis: "#cbd5e1", cursor: "rgba(15,23,42,0.05)",
    accent: "#2563eb", series: ["#257de0", "#00a07f", "#f47230"], // dataviz categorical slots 1, 3, 2
    severity: SEVERITY.light, sevText: { Critical: "#ffffff", High: "#ffffff", Medium: "#0b0b0b", Low: "#ffffff" },
    positive: "#b42318", negative: "#1b64be", success: "#059669", danger: "#dc2626", warn: "#d97706", track: "#e9edf3",
    ramp: ["#84b9f3", "#519ced", "#257de0", "#1b64be", "#0f4a96"], // sequential blue, ordinal-safe (>= step 250)
  },
  dark: {
    mode: "dark",
    surface: "#0e1525", surface2: "#121a2c", ink: "#e6ebf5", muted: "#9aa8c1", faint: "#7887a0",
    grid: "#1c2740", axis: "#2e3c5a", cursor: "rgba(255,255,255,0.05)",
    accent: "#4d8dff", series: ["#338ced", "#00a888", "#e76624"],
    severity: SEVERITY.dark, sevText: { Critical: "#ffffff", High: "#0b0b0b", Medium: "#0b0b0b", Low: "#0b0b0b" },
    positive: "#eb6263", negative: "#519ced", success: "#2fbf71", danger: "#f05252", warn: "#f5a524", track: "#1c2740",
    ramp: ["#1757ac", "#2370cd", "#338ced", "#6aabf1", "#9dc8f7"],
  },
};

export function ThemeProvider({ children }) {
  const [theme, setThemeState] = useState(initialTheme);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem(KEY, theme); } catch { /* ignore */ }
  }, [theme]);

  const setTheme = useCallback((t) => {
    const root = document.documentElement;
    root.classList.add("theme-transition");
    setThemeState(t);
    window.setTimeout(() => root.classList.remove("theme-transition"), 400);
  }, []);
  const toggle = useCallback(() => setTheme(theme === "dark" ? "light" : "dark"), [theme, setTheme]);

  const value = useMemo(() => ({ theme, setTheme, toggle, palette: PALETTES[theme] }), [theme, setTheme, toggle]);
  return <ThemeCtx.Provider value={value}>{children}</ThemeCtx.Provider>;
}

// Outside a provider (unit tests) fall back to the Day palette.
export const useTheme = () => useContext(ThemeCtx) || { theme: "light", setTheme: () => {}, toggle: () => {}, palette: PALETTES.light };
export const usePalette = () => useTheme().palette;

export const prefersReducedMotion = () =>
  typeof window !== "undefined" && !!window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
