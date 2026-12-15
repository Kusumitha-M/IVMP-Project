/** @type {import('tailwindcss').Config} */
// Every colour is a CSS variable (src/index.css) with a Day and a Night value, so one class works in both themes.
const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;

export default {
  content: ["./index.html", "./src/**/*.{js,jsx}"],
  // tone classes are composed at runtime (`tone-${tone}`), so keep every variant
  safelist: [{ pattern: /^tone-(info|accent|violet|success|warn|danger|neutral)$/ }],
  darkMode: ["selector", '[data-theme="dark"]'],
  theme: {
    extend: {
      colors: {
        page: v("bg"),
        plane: v("bg"),
        surface: { DEFAULT: v("surface"), 2: v("surface-2"), 3: v("surface-3") },
        line: { DEFAULT: v("line"), strong: v("line-strong") },
        ink: { DEFAULT: v("ink"), muted: v("ink-muted"), faint: v("ink-faint") },
        accent: { DEFAULT: v("accent"), strong: v("accent-strong"), ink: v("accent-ink"), fg: v("accent-fg") },
        danger: { DEFAULT: v("danger"), ink: v("danger-ink") },
        warn: { DEFAULT: v("warn"), ink: v("warn-ink") },
        success: { DEFAULT: v("success"), ink: v("success-ink") },
        info: { DEFAULT: v("info"), ink: v("info-ink") },
        violet: { DEFAULT: v("violet"), ink: v("violet-ink") },
        sev: {
          critical: v("sev-critical"), high: v("sev-high"), medium: v("sev-medium"), low: v("sev-low"),
        },
        sidebar: { DEFAULT: v("sidebar"), line: v("sidebar-line") },
      },
      fontFamily: {
        sans: ["Inter", "Segoe UI Variable Text", "Segoe UI", "system-ui", "-apple-system", "Roboto", "sans-serif"],
        mono: ["JetBrains Mono", "Cascadia Code", "Consolas", "ui-monospace", "monospace"],
      },
      boxShadow: {
        card: "0 1px 2px rgb(var(--shadow) / 0.06), 0 1px 3px rgb(var(--shadow) / 0.04)",
        lift: "0 10px 30px -12px rgb(var(--shadow) / 0.28), 0 4px 10px -6px rgb(var(--shadow) / 0.12)",
        pop: "0 24px 60px -20px rgb(var(--shadow) / 0.45), 0 8px 20px -10px rgb(var(--shadow) / 0.25)",
        glow: "0 0 0 1px rgb(var(--accent) / 0.35), 0 8px 24px -8px rgb(var(--accent) / 0.45)",
      },
      borderRadius: { xl: "0.875rem", "2xl": "1.125rem" },
      keyframes: {
        "fade-up": { from: { opacity: 0, transform: "translateY(6px)" }, to: { opacity: 1, transform: "none" } },
        "fade-in": { from: { opacity: 0 }, to: { opacity: 1 } },
        "scale-in": { from: { opacity: 0, transform: "scale(.97)" }, to: { opacity: 1, transform: "none" } },
        "slide-in-right": { from: { transform: "translateX(100%)" }, to: { transform: "none" } },
        "slide-in-left": { from: { transform: "translateX(-100%)" }, to: { transform: "none" } },
        shimmer: { from: { backgroundPosition: "-400px 0" }, to: { backgroundPosition: "400px 0" } },
        "toast-in": { from: { opacity: 0, transform: "translateY(8px) scale(.98)" }, to: { opacity: 1, transform: "none" } },
      },
      animation: {
        "fade-up": "fade-up .35s cubic-bezier(.2,.7,.2,1) both",
        "fade-in": "fade-in .2s ease-out both",
        "scale-in": "scale-in .18s cubic-bezier(.2,.7,.2,1) both",
        "slide-in-right": "slide-in-right .28s cubic-bezier(.2,.7,.2,1) both",
        "slide-in-left": "slide-in-left .25s cubic-bezier(.2,.7,.2,1) both",
        shimmer: "shimmer 1.4s linear infinite",
        "toast-in": "toast-in .25s cubic-bezier(.2,.7,.2,1) both",
      },
    },
  },
  plugins: [],
};
