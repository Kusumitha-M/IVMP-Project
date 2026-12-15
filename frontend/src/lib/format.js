import { PALETTES } from "./theme";

export const BANDS = ["Critical", "High", "Medium", "Low"];
// Day-mode severity colours (validated set; Night values live in theme.jsx / index.css).
export const BAND_COLOR = PALETTES.light.severity;
export const BAND_TEXT = PALETTES.light.sevText;
export const INK = { primary: PALETTES.light.ink, secondary: PALETTES.light.muted, grid: PALETTES.light.grid, axis: PALETTES.light.axis };
export const SERIES_1 = PALETTES.light.series[0];

export const fmtDate = (s) => (s ? new Date(s).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "–");
export const fmtDateTime = (s) => (s ? new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "–");
export const fmtPct = (p, digits = 2) => (p === null || p === undefined ? "–" : `${(p * 100).toFixed(digits)}%`);
export const fmtNum = (n, d = 1) => (n === null || n === undefined ? "–" : Number(n).toFixed(d));
export const fmtInt = (n) => (n === null || n === undefined ? "–" : Number(n).toLocaleString());
export const daysUntil = (s) => (s ? Math.round((new Date(s) - Date.now()) / 86400000) : null);
export const titleCase = (s) => (s || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
export const fmtAgo = (s) => {
  if (!s) return "–";
  const sec = Math.round((Date.now() - new Date(s)) / 1000);
  if (sec < 60) return "just now";
  const m = Math.round(sec / 60); if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60); if (h < 24) return `${h} h ago`;
  const d = Math.round(h / 24); return d < 30 ? `${d} d ago` : fmtDate(s);
};
// Probability as a compact percentage: 0.00042 -> "0.042%", 0.31 -> "31%".
export const fmtProb = (p) => {
  if (p === null || p === undefined) return "–";
  const v = p * 100;
  return v >= 10 ? `${v.toFixed(0)}%` : v >= 1 ? `${v.toFixed(1)}%` : v >= 0.01 ? `${v.toFixed(2)}%` : `${v.toFixed(3)}%`;
};
// Risk band for a 0-100 score (same cut-offs as the backend: 85 / 65 / 40).
export const bandFor = (score) => (score >= 85 ? "Critical" : score >= 65 ? "High" : score >= 40 ? "Medium" : "Low");
