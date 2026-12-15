import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ThemeSwitch } from "../components/Layout";
import { NAV_GROUPS, crumbs, isActive } from "../components/nav";
import { ThemeProvider, useTheme } from "../lib/theme";

function Probe() {
  const { theme, palette } = useTheme();
  return <span data-testid="probe">{theme}:{palette.mode}</span>;
}

describe("Day / Night theme", () => {
  afterEach(() => { localStorage.clear(); document.documentElement.removeAttribute("data-theme"); });

  it("toggles, applies data-theme and persists to localStorage", () => {
    document.documentElement.setAttribute("data-theme", "light");
    render(<ThemeProvider><ThemeSwitch /><Probe /></ThemeProvider>);
    expect(screen.getByTestId("probe")).toHaveTextContent("light:light");
    act(() => { fireEvent.click(screen.getByTestId("theme-toggle")); });
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(localStorage.getItem("ivmp_theme")).toBe("dark");
    expect(screen.getByTestId("probe")).toHaveTextContent("dark:dark");
    expect(screen.getByTestId("theme-toggle")).toHaveAccessibleName("Switch to Day mode");
  });

  it("restores the stored theme on a fresh mount (refresh)", () => {
    localStorage.setItem("ivmp_theme", "dark");
    render(<ThemeProvider><Probe /></ThemeProvider>);
    expect(screen.getByTestId("probe")).toHaveTextContent("dark:dark");
  });
});

describe("sidebar navigation model", () => {
  const items = NAV_GROUPS.flatMap((g) => g.items);
  it("has unique routes, each with a permission and icon", () => {
    expect(new Set(items.map((i) => i.to)).size).toBe(items.length);
    for (const i of items) { expect(i.perm).toMatch(/^[a-z_]+:[a-z]+$/); expect(i.icon).toBeTruthy(); }
  });
  it("highlights detail pages under their list entry", () => {
    const findings = items.find((i) => i.to === "/findings");
    expect(isActive(findings, "/findings/42")).toBe(true);
    expect(isActive(findings, "/fix-first")).toBe(false);
    const dash = items.find((i) => i.to === "/");
    expect(isActive(dash, "/findings")).toBe(false);
  });
  it("builds breadcrumbs", () => {
    expect(crumbs("/findings/42").map((c) => c.label)).toEqual(["Vulnerability management", "Vulnerabilities", "#42"]);
    expect(crumbs("/admin/api-keys").map((c) => c.label)).toEqual(["Administration", "Settings", "API keys"]);
  });
});
