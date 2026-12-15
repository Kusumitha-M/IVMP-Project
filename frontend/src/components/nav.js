// Sidebar structure. Every entry is an implemented route; entries are filtered by the user's permissions.
// `match` lists extra path prefixes that keep an entry highlighted (detail pages, sub-tabs).
export const NAV_GROUPS = [
  { title: "Overview", items: [
    { to: "/", label: "Dashboard", icon: "dashboard", perm: "dashboard:read", end: true },
  ] },
  { title: "Vulnerability management", items: [
    { to: "/findings", label: "Vulnerabilities", icon: "bug", perm: "findings:read" },
    { to: "/scans", label: "Vulnerability Scanning", icon: "radar", perm: "scans:read" },
    { to: "/cves", label: "CVE Explorer", icon: "search", perm: "intel:read" },
    { to: "/assets", label: "Asset Management", icon: "server", perm: "assets:read" },
  ] },
  { title: "Threat intelligence", items: [
    { to: "/ml", label: "ML Threat Analysis", icon: "brain", perm: "ml:read" },
    { to: "/fix-first", label: "Risk Prioritisation", icon: "target", perm: "findings:read" },
    { to: "/intel", label: "Threat Intelligence", icon: "globe", perm: "intel:read" },
  ] },
  { title: "Remediation", items: [
    { to: "/remediations", label: "Recommendations", icon: "wrench", perm: "remediation:read" },
    { to: "/remediation-workflow", label: "Remediation Workflow", icon: "workflow", perm: "remediation:read" },
    { to: "/verification", label: "Rescan & Verification", icon: "rescan", perm: "scans:read" },
    { to: "/acceptances", label: "Risk Acceptance", icon: "clipboardCheck", perm: "findings:read" },
    { to: "/sla", label: "SLA Monitoring", icon: "timer", perm: "sla:read" },
  ] },
  { title: "Reporting", items: [
    { to: "/reports", label: "Reports & Analytics", icon: "report", perm: "reports:read" },
    { to: "/admin/audit", label: "Audit Logs", icon: "audit", perm: "audit:read" },
  ] },
  { title: "Administration", items: [
    { to: "/admin/users", label: "User Management", icon: "users", perm: "users:read" },
    { to: "/admin/risk", label: "Settings", icon: "settings", perm: "dashboard:read", match: ["/admin/risk", "/admin/api-keys", "/admin/anomalies", "/admin/system"] },
  ] },
];

const ALL = NAV_GROUPS.flatMap((g) => g.items.map((i) => ({ ...i, group: g.title })));

export function isActive(item, pathname) {
  if (item.end) return pathname === item.to;
  const prefixes = item.match || [item.to];
  return prefixes.some((p) => pathname === p || pathname.startsWith(`${p}/`));
}

const EXTRA = {
  "/notifications": { group: "Overview", label: "Notifications" },
  "/account": { group: "Overview", label: "My account" },
};

// Breadcrumb trail for a pathname: [group, page, detail?]
export function crumbs(pathname) {
  const item = ALL.find((i) => !i.end && isActive(i, pathname)) || (pathname === "/" ? ALL[0] : null) || EXTRA[pathname];
  if (!item) return [{ label: "Dashboard", to: "/" }];
  const trail = [{ label: item.group }, { label: item.label, to: item.to }];
  const rest = item.to && pathname.length > item.to.length && !item.match ? pathname.slice(item.to.length + 1) : "";
  if (rest && /^\d+$/.test(rest)) trail.push({ label: `#${rest}` });
  if (item.match && pathname !== item.to) {
    const tab = pathname.split("/").pop();
    trail.push({ label: { "api-keys": "API keys", anomalies: "Anomalies", system: "System" }[tab] || tab });
  }
  return trail;
}
