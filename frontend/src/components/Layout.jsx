import { useCallback, useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { fmtAgo, titleCase } from "../lib/format";
import { useTheme } from "../lib/theme";
import Icon from "./icons";
import { NAV_GROUPS, crumbs, isActive } from "./nav";

export function Logo({ compact = false }) {
  return (
    <div className="flex items-center gap-2.5">
      <img src="/favicon.svg" alt="" className="h-8 w-8 rounded-lg shadow-glow" />
      {!compact && (
        <div className="min-w-0 leading-tight">
          <div className="text-[15px] font-semibold tracking-tight text-ink">IVMP</div>
          <div className="truncate text-[11px] text-ink-faint">Intelligent Vulnerability Management</div>
        </div>
      )}
    </div>
  );
}

// ------------------------------------------------------------------------------------------------ sidebar
function Sidebar({ collapsed, onToggle, mobile, onNavigate }) {
  const { can } = useAuth();
  const { pathname } = useLocation();
  const [tip, setTip] = useState(null);
  const groups = NAV_GROUPS.map((g) => ({ ...g, items: g.items.filter((i) => can(i.perm)) })).filter((g) => g.items.length);
  const narrow = collapsed && !mobile;
  return (
    <div className="flex h-full flex-col">
      <div className={`flex h-16 shrink-0 items-center border-b border-sidebar-line ${narrow ? "justify-center px-2" : "px-5"}`}>
        <Link to="/" onClick={onNavigate} aria-label="IVMP dashboard"><Logo compact={narrow} /></Link>
      </div>
      <nav className="flex-1 overflow-y-auto overflow-x-hidden px-3 py-3" aria-label="Main">
        {groups.map((g) => (
          <div key={g.title} className="mb-3 last:mb-0">
            {narrow ? <div className="mx-auto mb-2 h-px w-6 bg-sidebar-line" /> : <div className="eyebrow mb-1 px-3">{g.title}</div>}
            <ul className="space-y-0.5">
              {g.items.map((item) => {
                const on = isActive(item, pathname);
                return (
                  <li key={item.to}>
                    <NavLink to={item.to} end={item.end} onClick={onNavigate} aria-current={on ? "page" : undefined}
                      aria-label={narrow ? item.label : undefined}
                      onMouseEnter={(e) => narrow && setTip({ label: item.label, top: e.currentTarget.getBoundingClientRect().top + 18 })}
                      onMouseLeave={() => setTip(null)} onFocus={(e) => narrow && setTip({ label: item.label, top: e.currentTarget.getBoundingClientRect().top + 18 })} onBlur={() => setTip(null)}
                      className={`group relative flex items-center gap-3 rounded-lg text-sm font-medium transition-colors duration-150 ${narrow ? "h-9 justify-center" : "px-3 py-1.5"} ${on ? "bg-accent/10 text-accent-ink" : "text-ink-muted hover:bg-surface-3 hover:text-ink"}`}>
                      {on && <span className="absolute -left-3 top-1/2 h-5 w-1 -translate-y-1/2 rounded-r-full bg-accent" />}
                      <Icon name={item.icon} size={18} className={on ? "text-accent-ink" : "text-ink-faint group-hover:text-ink-muted"} />
                      {!narrow && <span className="truncate">{item.label}</span>}
                    </NavLink>
                  </li>
                );
              })}
            </ul>
          </div>
        ))}
      </nav>
      {!mobile && (
        <div className="shrink-0 border-t border-sidebar-line p-3">
          <button onClick={onToggle} className={`flex w-full items-center gap-3 rounded-lg px-3 py-2 text-sm text-ink-faint transition hover:bg-surface-3 hover:text-ink ${narrow ? "justify-center px-0" : ""}`}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"} aria-expanded={!collapsed}>
            <Icon name={collapsed ? "chevronRight" : "chevronLeft"} size={18} />{!narrow && <span>Collapse</span>}
          </button>
        </div>
      )}
      {tip && <div className="pointer-events-none fixed left-[84px] z-[60] -translate-y-1/2 animate-fade-in whitespace-nowrap rounded-md bg-[#0b1220] px-2.5 py-1.5 text-xs font-medium text-white shadow-pop" style={{ top: tip.top }}>{tip.label}</div>}
    </div>
  );
}

// ------------------------------------------------------------------------------------------------ header widgets
function useClickAway(ref, onAway) {
  useEffect(() => {
    const f = (e) => { if (ref.current && !ref.current.contains(e.target)) onAway(); };
    const k = (e) => { if (e.key === "Escape") onAway(); };
    document.addEventListener("mousedown", f); document.addEventListener("keydown", k);
    return () => { document.removeEventListener("mousedown", f); document.removeEventListener("keydown", k); };
  }, [ref, onAway]);
}

export function ThemeSwitch() {
  const { theme, toggle } = useTheme();
  const dark = theme === "dark";
  return (
    <button onClick={toggle} className="group relative inline-flex h-9 items-center gap-2 rounded-full border border-line bg-surface-2 pl-1 pr-3 text-xs font-medium text-ink-muted shadow-sm transition hover:border-line-strong hover:text-ink"
      aria-label={dark ? "Switch to Day mode" : "Switch to Night mode"} title={dark ? "Switch to Day mode" : "Switch to Night mode"} data-testid="theme-toggle">
      <span className="relative flex h-7 w-7 items-center justify-center overflow-hidden rounded-full bg-surface shadow-card ring-1 ring-line">
        <Icon name="sun" size={15} className={`absolute text-amber-500 transition-all duration-500 ${dark ? "rotate-90 scale-0 opacity-0" : "rotate-0 scale-100 opacity-100"}`} />
        <Icon name="moon" size={15} className={`absolute text-accent-ink transition-all duration-500 ${dark ? "rotate-0 scale-100 opacity-100" : "-rotate-90 scale-0 opacity-0"}`} />
      </span>
      <span className="hidden sm:inline">{dark ? "Night" : "Day"}</span>
    </button>
  );
}

function GlobalSearch() {
  const nav = useNavigate();
  const { can } = useAuth();
  const [q, setQ] = useState("");
  const ref = useRef();
  useEffect(() => {
    const f = (e) => {
      const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement?.tagName);
      if ((e.key === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !typing)) { e.preventDefault(); ref.current?.focus(); }
    };
    document.addEventListener("keydown", f);
    return () => document.removeEventListener("keydown", f);
  }, []);
  const submit = (e) => {
    e.preventDefault();
    const v = q.trim();
    if (!v) return;
    if (/^CVE-\d{4}-\d{4,}$/i.test(v) && can("intel:read")) nav(`/cves?id=${encodeURIComponent(v.toUpperCase())}`);
    else nav(`/findings?search=${encodeURIComponent(v)}&status=all`);
    ref.current?.blur();
  };
  return (
    <form onSubmit={submit} role="search" className="relative hidden w-full max-w-md md:block">
      <Icon name="search" size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
      <input ref={ref} value={q} onChange={(e) => setQ(e.target.value)} aria-label="Global search"
        placeholder="Search CVEs, packages, assets…" className="input h-9 rounded-full bg-surface-2 pl-9 pr-16 shadow-none" />
      <span className="pointer-events-none absolute right-3 top-1/2 flex -translate-y-1/2 gap-0.5"><span className="kbd">Ctrl</span><span className="kbd">K</span></span>
    </form>
  );
}

function Notifications() {
  const { can } = useAuth();
  const [data, setData] = useState({ unread: 0, items: [] });
  const [open, setOpen] = useState(false);
  const ref = useRef();
  const close = useCallback(() => setOpen(false), []);
  useClickAway(ref, close);
  const load = useCallback(() => api("/notifications?size=6").then((r) => setData({ unread: r.unread, items: r.items })).catch(() => {}), []);
  useEffect(() => {
    if (!can("notifications:read")) return undefined;
    load();
    const t = setInterval(load, 60000);
    return () => clearInterval(t);
  }, [can, load]);
  if (!can("notifications:read")) return null;
  return (
    <div className="relative" ref={ref}>
      <button className="icon-btn relative" onClick={() => { setOpen(!open); if (!open) load(); }} aria-label={`Notifications, ${data.unread} unread`} aria-expanded={open}>
        <Icon name="bell" size={19} />
        {data.unread > 0 && <span className="num absolute right-1 top-1 flex h-4 min-w-[1rem] items-center justify-center rounded-full bg-danger px-1 text-[10px] font-semibold text-white ring-2 ring-surface">{data.unread > 99 ? "99+" : data.unread}</span>}
      </button>
      {open && (
        <div className="absolute right-0 top-11 z-50 w-[min(380px,calc(100vw-1.5rem))] animate-scale-in overflow-hidden rounded-xl border border-line bg-surface shadow-pop">
          <div className="flex items-center justify-between border-b border-line px-4 py-3">
            <div className="text-sm font-semibold">Notifications</div>
            {data.unread > 0 && <button className="text-xs font-medium text-accent-ink hover:underline" onClick={async () => { await api("/notifications/read", { method: "POST" }).catch(() => {}); load(); }}>Mark all read</button>}
          </div>
          <ul className="max-h-80 overflow-y-auto">
            {data.items.length ? data.items.map((n) => (
              <li key={n.id} className={`border-b border-line/70 px-4 py-3 last:border-0 ${n.is_read ? "" : "bg-accent/5"}`}>
                <div className="flex items-start gap-2.5">
                  <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${n.is_read ? "bg-line-strong" : "bg-accent"}`} />
                  <div className="min-w-0"><div className="line-clamp-2 text-sm font-medium">{n.subject}</div><div className="mt-0.5 text-xs text-ink-faint">{fmtAgo(n.at)}</div></div>
                </div>
              </li>
            )) : <li className="px-4 py-8 text-center text-sm text-ink-faint">You're all caught up.</li>}
          </ul>
          <Link to="/notifications" onClick={close} className="block border-t border-line px-4 py-2.5 text-center text-xs font-medium text-accent-ink hover:bg-surface-2">View all notifications</Link>
        </div>
      )}
    </div>
  );
}

const ROLE_TONE = { admin: "violet", analyst: "accent", developer: "info", auditor: "warn", executive: "success" };

function UserMenu() {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const ref = useRef();
  const close = useCallback(() => setOpen(false), []);
  useClickAway(ref, close);
  const name = user.full_name || user.email.split("@")[0];
  const initials = name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((s) => s[0].toUpperCase()).join("");
  return (
    <div className="relative" ref={ref}>
      <button onClick={() => setOpen(!open)} className="flex items-center gap-2.5 rounded-full py-1 pl-1 pr-2 transition hover:bg-surface-3" aria-expanded={open} aria-label="User menu">
        <span className="flex h-8 w-8 items-center justify-center rounded-full bg-gradient-to-br from-[#3b82f6] to-[#7c3aed] text-xs font-semibold text-white">{initials}</span>
        <span className="hidden text-left leading-tight lg:block">
          <span className="block max-w-[10rem] truncate text-sm font-medium text-ink">{name}</span>
          <span className="block text-[11px] text-ink-faint">{titleCase(user.role)}</span>
        </span>
        <Icon name="chevronDown" size={15} className="hidden text-ink-faint lg:block" />
      </button>
      {open && (
        <div className="absolute right-0 top-12 z-50 w-64 animate-scale-in overflow-hidden rounded-xl border border-line bg-surface p-1.5 shadow-pop">
          <div className="px-3 py-2.5">
            <div className="truncate text-sm font-semibold">{name}</div>
            <div className="truncate text-xs text-ink-faint">{user.email}</div>
            <span className={`pill tone-${ROLE_TONE[user.role] || "neutral"} mt-2`}><Icon name="shield" size={12} />{titleCase(user.role)}</span>
          </div>
          <div className="my-1 h-px bg-line" />
          <Link to="/account" onClick={close} title="My account: password and MFA" className="flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-ink-muted hover:bg-surface-3 hover:text-ink"><Icon name="user" size={16} />My account</Link>
          <button onClick={logout} className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm text-ink-muted hover:bg-surface-3 hover:text-ink"><Icon name="logout" size={16} />Sign out</button>
        </div>
      )}
    </div>
  );
}

function Breadcrumbs() {
  const { pathname } = useLocation();
  const trail = crumbs(pathname);
  return (
    <nav aria-label="Breadcrumb" className="hidden min-w-0 items-center gap-1.5 text-sm xl:flex">
      {trail.map((c, i) => (
        <span key={i} className="flex min-w-0 items-center gap-1.5">
          {i > 0 && <Icon name="chevronRight" size={14} className="text-ink-faint" />}
          {c.to && i < trail.length - 1 ? <Link to={c.to} className="truncate text-ink-muted hover:text-ink">{c.label}</Link>
            : <span className={`truncate ${i === trail.length - 1 ? "font-medium text-ink" : "text-ink-faint"}`} aria-current={i === trail.length - 1 ? "page" : undefined}>{c.label}</span>}
        </span>
      ))}
    </nav>
  );
}

// ------------------------------------------------------------------------------------------------ layout
export default function Layout() {
  const { user } = useAuth();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(() => { try { return localStorage.getItem("ivmp_sidebar") === "collapsed"; } catch { return false; } });
  const [mobileOpen, setMobileOpen] = useState(false);
  useEffect(() => { try { localStorage.setItem("ivmp_sidebar", collapsed ? "collapsed" : "expanded"); } catch { /* ignore */ } }, [collapsed]);
  useEffect(() => { setMobileOpen(false); window.scrollTo?.(0, 0); }, [location.pathname]);

  return (
    <div className="flex min-h-screen">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[80] focus:rounded-lg focus:bg-surface focus:px-3 focus:py-2 focus:shadow-pop">Skip to content</a>
      <aside className={`sticky top-0 hidden h-screen shrink-0 border-r border-sidebar-line bg-sidebar transition-[width] duration-300 ease-out lg:block ${collapsed ? "w-[76px]" : "w-[264px]"}`}>
        <Sidebar collapsed={collapsed} onToggle={() => setCollapsed(!collapsed)} />
      </aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation">
          <div className="absolute inset-0 animate-fade-in bg-[#020617]/55" onClick={() => setMobileOpen(false)} />
          <aside className="absolute left-0 top-0 h-full w-[280px] animate-slide-in-left border-r border-sidebar-line bg-sidebar shadow-pop">
            <button className="icon-btn absolute right-2 top-3.5" onClick={() => setMobileOpen(false)} aria-label="Close navigation"><Icon name="x" size={18} /></button>
            <Sidebar mobile onNavigate={() => setMobileOpen(false)} />
          </aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-40 flex h-16 items-center gap-3 border-b border-line bg-surface/80 px-4 backdrop-blur-xl sm:px-6">
          <button className="icon-btn lg:hidden" onClick={() => setMobileOpen(true)} aria-label="Open navigation"><Icon name="menu" size={20} /></button>
          <div className="lg:hidden"><Logo compact /></div>
          <Breadcrumbs />
          <div className="flex flex-1 justify-center px-2"><GlobalSearch /></div>
          <div className="flex items-center gap-1.5 sm:gap-2">
            <span className={`pill tone-${ROLE_TONE[user.role] || "neutral"} hidden md:inline-flex`} title="Your role"><Icon name="shield" size={12} />{titleCase(user.role)}</span>
            <Notifications />
            <ThemeSwitch />
            <div className="mx-1 hidden h-6 w-px bg-line sm:block" />
            <UserMenu />
          </div>
        </header>
        <main id="main" className="min-w-0 flex-1 px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
          <div key={location.pathname.split("/").slice(0, 2).join("/")} className="page-enter mx-auto max-w-[1600px]"><Outlet /></div>
        </main>
      </div>
    </div>
  );
}
