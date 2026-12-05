export const BANDS = ["Critical", "High", "Medium", "Low"];
// validated ordinal ramp (see tailwind.config.js)
export const BAND_COLOR = { Critical: "#7f1d1d", High: "#b42318", Medium: "#e0473a", Low: "#f08c7c" };
export const BAND_TEXT = { Critical: "#ffffff", High: "#ffffff", Medium: "#ffffff", Low: "#191919" };
export const INK = { primary: "#191919", secondary: "#666666", grid: "#e7e7e7", axis: "#c2c2c2" };
export const SERIES_1 = "#257de0";

export const fmtDate = (s) => (s ? new Date(s).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "–");
export const fmtDateTime = (s) => (s ? new Date(s).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "–");
export const fmtPct = (p, digits = 2) => (p === null || p === undefined ? "–" : `${(p * 100).toFixed(digits)}%`);
export const fmtNum = (n, d = 1) => (n === null || n === undefined ? "–" : Number(n).toFixed(d));
export const daysUntil = (s) => (s ? Math.round((new Date(s) - Date.now()) / 86400000) : null);
export const titleCase = (s) => (s || "").replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
