import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { titleCase } from "../lib/format";

const NAV = [
  { to: "/", label: "Overview", perm: "dashboard:read", end: true },
  { to: "/fix-first", label: "Fix First", perm: "findings:read" },
  { to: "/findings", label: "Vulnerabilities", perm: "findings:read" },
  { to: "/assets", label: "Assets", perm: "assets:read" },
  { to: "/scans", label: "Scans", perm: "scans:read" },
  { to: "/remediations", label: "Remediation", perm: "remediation:read" },
  { to: "/acceptances", label: "Risk acceptance", perm: "findings:read" },
  { to: "/sla", label: "SLA monitoring", perm: "sla:read" },
  { to: "/intel", label: "Threat intelligence", perm: "intel:read" },
  { to: "/ml", label: "ML model", perm: "ml:read" },
  { to: "/reports", label: "Reports", perm: "reports:read" },
  { to: "/admin", label: "Administration", perm: "audit:read" },
];

export default function Layout() {
  const { user, logout, can } = useAuth();
  const [unread, setUnread] = useState(0);
  useEffect(() => {
    if (!can("notifications:read")) return;
    const load = () => api("/notifications?size=1").then((r) => setUnread(r.unread)).catch(() => {});
    load();
    const t = setInterval(load, 60000);
    return () => clearInterval(t);
  }, [can]);
  return (
    <div className="flex min-h-screen">
      <aside className="w-56 shrink-0 border-r border-black/10 bg-white">
        <div className="flex items-center gap-2 px-4 py-4">
          <img src="/favicon.svg" alt="" className="h-7 w-7" />
          <div><div className="text-sm font-semibold leading-tight">IVMP</div><div className="text-[11px] text-ink-muted">Vulnerability management</div></div>
        </div>
        <nav className="px-2 pb-4" aria-label="Main">
          {NAV.filter((n) => can(n.perm)).map((n) => (
            <NavLink key={n.to} to={n.to} end={n.end}
              className={({ isActive }) => `block rounded-md px-3 py-1.5 text-sm ${isActive ? "bg-slate-800 text-white" : "text-ink hover:bg-slate-100"}`}>
              {n.label}
            </NavLink>
          ))}
        </nav>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-end gap-4 border-b border-black/10 bg-white px-6 py-2.5 text-sm">
          {can("notifications:read") && (
            <NavLink to="/notifications" className="relative text-ink-muted hover:text-ink" aria-label={`Notifications, ${unread} unread`}>
              Notifications{unread > 0 && <span className="ml-1 rounded-full bg-red-800 px-1.5 text-[11px] text-white num">{unread}</span>}
            </NavLink>
          )}
          <NavLink to="/account" className="text-ink-muted hover:text-ink" title="My account: password and MFA">{user.email} · {titleCase(user.role)}</NavLink>
          <button className="btn" onClick={logout}>Sign out</button>
        </header>
        <main className="min-w-0 flex-1 p-6"><Outlet /></main>
      </div>
    </div>
  );
}
