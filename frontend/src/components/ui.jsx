import { useEffect, useRef, useState } from "react";
import { Link, NavLink } from "react-router-dom";
import { prefersReducedMotion } from "../lib/theme";
import { titleCase } from "../lib/format";
import Icon from "./icons";

// ------------------------------------------------------------------------------------------------ badges & pills
export function BandBadge({ band, score }) {
  if (!band) return null;
  return (
    <span className="sev num" data-band={band} title={`Risk band ${band}`}>
      {score !== undefined && score !== null ? `${Number(score).toFixed(1)} · ` : ""}{band}
    </span>
  );
}

const STATUS_TONE = {
  new: "info", open: "info", in_progress: "violet", reopened: "warn", fixed: "success", verified: "success",
  accepted_risk: "neutral", false_positive: "neutral", proposed: "accent", approved: "violet", resolved: "info",
  rejected: "neutral", completed: "success", failed: "danger", processing: "violet", queued: "neutral", pending: "warn",
  expired: "neutral", unclassified: "warn", active: "success", decommissioned: "neutral", quarantined: "danger",
  sent: "success", skipped: "neutral", error: "danger",
};
export function Status({ value }) {
  return <span className={`pill pill-dot tone-${STATUS_TONE[value] || "neutral"}`}>{titleCase(value)}</span>;
}

export function Pill({ tone = "neutral", icon, children, className = "" }) {
  return <span className={`pill tone-${tone} ${className}`}>{icon && <Icon name={icon} size={12} />}{children}</span>;
}

export function IconTile({ icon, tone = "accent", size = "md" }) {
  const s = size === "lg" ? "h-11 w-11" : size === "sm" ? "h-8 w-8" : "h-10 w-10";
  return (
    <span className={`tone-${tone} inline-flex ${s} shrink-0 items-center justify-center rounded-xl`}
      style={{ background: "rgb(var(--c) / .12)", color: "rgb(var(--ci))", boxShadow: "inset 0 0 0 1px rgb(var(--c) / .22)" }}>
      <Icon name={icon} size={size === "sm" ? 16 : 20} />
    </span>
  );
}

// ------------------------------------------------------------------------------------------------ numbers
export function CountUp({ value, decimals = 0, duration = 900, suffix = "" }) {
  const [shown, setShown] = useState(prefersReducedMotion() ? value : 0);
  const from = useRef(0);
  useEffect(() => {
    if (value === null || value === undefined || Number.isNaN(Number(value))) return undefined;
    if (prefersReducedMotion()) { setShown(value); return undefined; }
    const start = performance.now(), a = from.current, b = Number(value);
    let raf;
    const tick = (t) => {
      const k = Math.min(1, (t - start) / duration), e = 1 - Math.pow(1 - k, 3);
      setShown(a + (b - a) * e);
      if (k < 1) raf = requestAnimationFrame(tick); else from.current = b;
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value, duration]);
  if (value === null || value === undefined) return "–";
  return <>{Number(shown).toLocaleString(undefined, { minimumFractionDigits: decimals, maximumFractionDigits: decimals })}{suffix}</>;
}

// Plain-SVG sparkline (no axes): area + line + end dot. Values are real series points; nothing is interpolated.
export function Sparkline({ values, color = "rgb(var(--accent))", height = 36, className = "" }) {
  const id = useRef(`sp${Math.random().toString(36).slice(2, 8)}`).current;
  const pts = (values || []).filter((x) => x !== null && x !== undefined);
  if (pts.length < 2) return null;
  const w = 120, h = height, pad = 3;
  const lo = Math.min(...pts), hi = Math.max(...pts), span = hi - lo || 1;
  const xy = pts.map((v, i) => [pad + (i * (w - 2 * pad)) / (pts.length - 1), hi === lo ? h / 2 : h - pad - ((v - lo) / span) * (h - 2 * pad)]);
  const line = xy.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const last = xy[xy.length - 1];
  return (
    <svg viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none" className={`block w-full ${className}`} style={{ height }} aria-hidden>
      <defs><linearGradient id={id} x1="0" x2="0" y1="0" y2="1"><stop offset="0" stopColor={color} stopOpacity=".28" /><stop offset="1" stopColor={color} stopOpacity="0" /></linearGradient></defs>
      <path d={`${line} L${last[0].toFixed(1)},${h} L${pad},${h} Z`} fill={`url(#${id})`} />
      <path d={line} fill="none" stroke={color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
      <circle cx={last[0]} cy={last[1]} r="2.5" fill={color} />
    </svg>
  );
}

export function Delta({ value, unit = "", goodWhen = "down", label }) {
  if (value === null || value === undefined) return null;
  if (value === 0) return <span className="pill tone-neutral"><Icon name="activity" size={12} />No change{label ? ` ${label}` : ""}</span>;
  const good = goodWhen === "down" ? value < 0 : value > 0;
  return (
    <span className={`pill tone-${good ? "success" : "danger"}`}>
      <Icon name={value > 0 ? "trendUp" : "trendDown"} size={12} />{value > 0 ? "+" : ""}{value}{unit}{label ? ` ${label}` : ""}
    </span>
  );
}

// ------------------------------------------------------------------------------------------------ cards
export function Stat({ label, value, sub, tone, icon }) {
  return (
    <div className="card flex items-start gap-3 p-4">
      {icon && <IconTile icon={icon} tone={tone === "alert" ? "danger" : tone || "accent"} size="sm" />}
      <div className="min-w-0">
        <div className="text-xs font-medium text-ink-muted">{label}</div>
        <div className={`mt-0.5 text-2xl font-semibold tracking-tight ${tone === "alert" ? "text-danger-ink" : ""}`}>{value}</div>
        {sub && <div className="mt-0.5 text-xs text-ink-faint">{sub}</div>}
      </div>
    </div>
  );
}

export function Section({ title, subtitle, actions, icon, children, className = "", flush = false, id }) {
  return (
    <section className={`card flex flex-col ${flush ? "p-0" : ""} ${className}`} id={id}>
      {(title || actions) && (
        <div className={`flex flex-wrap items-start justify-between gap-x-3 gap-y-2 ${flush ? "border-b border-line px-5 py-4" : "mb-4"}`}>
          <div className="flex min-w-0 items-start gap-2.5">
            {icon && <span className="mt-0.5 text-ink-faint"><Icon name={icon} size={16} /></span>}
            <div className="min-w-0">
              <h2 className="text-[15px] font-semibold leading-tight text-ink">{title}</h2>
              {subtitle && <p className="mt-1 text-xs text-ink-faint">{subtitle}</p>}
            </div>
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className="min-w-0 flex-1">{children}</div>
    </section>
  );
}

export function KV({ items }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-5 gap-y-2 text-sm">
      {items.filter(Boolean).map(([k, v]) => (
        <div key={k} className="contents"><dt className="text-ink-faint">{k}</dt><dd className="min-w-0 break-words text-ink">{v ?? "–"}</dd></div>
      ))}
    </dl>
  );
}

export function PageHeader({ title, subtitle, actions, icon, eyebrow }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="flex min-w-0 items-center gap-3.5">
        {icon && <IconTile icon={icon} size="lg" />}
        <div className="min-w-0">
          {eyebrow && <div className="eyebrow mb-1">{eyebrow}</div>}
          <h1 className="h1 break-words">{title}</h1>
          {subtitle && <p className="mt-1 max-w-3xl text-sm text-ink-muted">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

// ------------------------------------------------------------------------------------------------ states
export function Skeleton({ className = "h-4 w-full" }) { return <div className={`skeleton ${className}`} />; }

export function Loading({ label = "Loading…", rows = 4 }) {
  return (
    <div className="space-y-3 py-2" role="status" aria-label={label}>
      {Array.from({ length: rows }).map((_, i) => <Skeleton key={i} className={`h-4 ${["w-full", "w-11/12", "w-4/5", "w-2/3"][i % 4]}`} />)}
      <span className="sr-only">{label}</span>
    </div>
  );
}

export function PageSkeleton() {
  return (
    <div className="space-y-6" role="status" aria-label="Loading page">
      <div className="space-y-2"><Skeleton className="h-7 w-64" /><Skeleton className="h-4 w-96 max-w-full" /></div>
      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">{Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-32 rounded-xl" />)}</div>
      <div className="grid gap-4 lg:grid-cols-3"><Skeleton className="h-72 rounded-xl lg:col-span-2" /><Skeleton className="h-72 rounded-xl" /></div>
      <span className="sr-only">Loading…</span>
    </div>
  );
}

export function ErrorBox({ error, onRetry }) {
  if (!error) return null;
  return (
    <div className="callout tone-danger" role="alert">
      <Icon name="alertCircle" size={18} className="mt-0.5" />
      <div className="flex-1"><span className="font-semibold">Error{error.status ? ` ${error.status}` : ""}: </span>{error.message}</div>
      {onRetry && <button className="btn btn-sm" onClick={onRetry}><Icon name="refresh" size={14} />Retry</button>}
    </div>
  );
}

export function Callout({ tone = "info", icon = "info", title, children, className = "" }) {
  return (
    <div className={`callout tone-${tone} ${className}`} role={tone === "danger" ? "alert" : "status"}>
      <Icon name={icon} size={18} className="mt-0.5" />
      <div className="min-w-0 flex-1">{title && <div className="font-semibold">{title}</div>}<div className={title ? "text-ink-muted" : ""}>{children}</div></div>
    </div>
  );
}

export function Empty({ icon = "inbox", title, children, action, compact = false }) {
  return (
    <div className={`flex flex-col items-center justify-center rounded-xl border border-dashed border-line-strong/70 text-center ${compact ? "px-4 py-6" : "px-6 py-10"}`}>
      <span className="mb-3 inline-flex h-11 w-11 items-center justify-center rounded-full bg-surface-3 text-ink-faint"><Icon name={icon} size={20} /></span>
      {title && <div className="text-sm font-semibold text-ink">{title}</div>}
      {children && <div className="mt-1 max-w-md text-sm text-ink-muted">{children}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

// ------------------------------------------------------------------------------------------------ navigation
export function Pagination({ page, size, total, onPage }) {
  const pages = Math.max(1, Math.ceil(total / size));
  const from = total ? (page - 1) * size + 1 : 0, to = Math.min(total, page * size);
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line px-4 py-3 text-xs text-ink-muted">
      <span className="num">{total ? `${from}–${to} of ${total}` : "0"} item{total === 1 ? "" : "s"}</span>
      <div className="flex items-center gap-2">
        <button className="btn btn-sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
        <span className="num px-1">Page {page} / {pages}</span>
        <button className="btn btn-sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </div>
    </div>
  );
}

// Route tabs: plain links (NavLink sets aria-current="page"), not ARIA tabs – there are no tab panels to control.
export function Tabs({ items, label = "Sections" }) {
  return (
    <nav aria-label={label} className="mb-6 flex gap-1 overflow-x-auto rounded-xl border border-line bg-surface p-1 shadow-card">
      {items.map(({ to, label: text, icon }) => (
        <NavLink key={to} to={to}
          className={({ isActive }) => `inline-flex shrink-0 items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-medium transition ${isActive ? "bg-accent/10 text-accent-ink shadow-[inset_0_0_0_1px_rgb(var(--accent)/.25)]" : "text-ink-muted hover:bg-surface-3 hover:text-ink"}`}>
          {icon && <Icon name={icon} size={15} />}{text}
        </NavLink>
      ))}
    </nav>
  );
}

export function Segmented({ options, value, onChange, label, size = "md" }) {
  return (
    <div className="inline-flex rounded-lg border border-line bg-surface-2 p-0.5" role="radiogroup" aria-label={label}>
      {options.map((o) => {
        const [v, text] = Array.isArray(o) ? o : [o, o];
        const on = v === value;
        return (
          <button key={String(v)} type="button" role="radio" aria-checked={on} onClick={() => onChange(v)}
            className={`rounded-md font-medium transition ${size === "sm" ? "px-2 py-0.5 text-xs" : "px-2.5 py-1 text-xs"} ${on ? "bg-surface text-ink shadow-card ring-1 ring-line" : "text-ink-muted hover:text-ink"}`}>
            {text}
          </button>
        );
      })}
    </div>
  );
}

export function ProgressBar({ value, max = 100, tone = "accent", className = "h-1.5", label }) {
  const pct = Math.max(0, Math.min(100, max ? (100 * value) / max : 0));
  return (
    <div className={`w-full overflow-hidden rounded-full bg-surface-3 ${className}`} role="progressbar" aria-valuenow={Math.round(pct)} aria-valuemin={0} aria-valuemax={100} aria-label={label}>
      <div className={`tone-${tone} h-full rounded-full transition-[width] duration-700 ease-out`} style={{ width: `${pct}%`, background: "rgb(var(--c))" }} />
    </div>
  );
}

export function SeverityBar({ score }) {
  const band = score >= 85 ? "Critical" : score >= 65 ? "High" : score >= 40 ? "Medium" : "Low";
  return (
    <div className="flex items-center gap-2">
      <div className="h-1.5 w-16 overflow-hidden rounded-full bg-surface-3">
        <div className="h-full rounded-full" style={{ width: `${Math.min(100, score)}%`, background: `rgb(var(--sev-${band.toLowerCase()}))` }} />
      </div>
      <span className="num text-xs text-ink-muted">{Number(score).toFixed(1)}</span>
    </div>
  );
}

// ------------------------------------------------------------------------------------------------ overlays
function useEscape(onClose) {
  useEffect(() => {
    const f = (e) => { if (e.key === "Escape") onClose?.(); };
    document.addEventListener("keydown", f);
    return () => document.removeEventListener("keydown", f);
  }, [onClose]);
}

export function Modal({ title, onClose, children, wide = false }) {
  useEscape(onClose);
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" role="dialog" aria-modal="true" aria-label={title}>
      <div className="absolute inset-0 animate-fade-in bg-[#020617]/55 backdrop-blur-[2px]" onClick={onClose} />
      <div className={`relative w-full ${wide ? "max-w-2xl" : "max-w-lg"} max-h-[90vh] animate-scale-in overflow-y-auto rounded-2xl border border-line bg-surface p-6 shadow-pop`}>
        <div className="mb-4 flex items-center justify-between gap-3">
          <h2 className="text-base font-semibold">{title}</h2>
          <button className="icon-btn -mr-2" onClick={onClose} aria-label="Close"><Icon name="x" size={18} /></button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function Drawer({ title, subtitle, onClose, children, footer }) {
  useEscape(onClose);
  return (
    <div className="fixed inset-0 z-50" role="dialog" aria-modal="true" aria-label={title}>
      <div className="absolute inset-0 animate-fade-in bg-[#020617]/45 backdrop-blur-[1px]" onClick={onClose} />
      <aside className="absolute right-0 top-0 flex h-full w-full max-w-xl animate-slide-in-right flex-col border-l border-line bg-surface shadow-pop">
        <div className="flex items-start justify-between gap-3 border-b border-line px-6 py-4">
          <div className="min-w-0"><h2 className="truncate text-base font-semibold">{title}</h2>{subtitle && <p className="mt-0.5 truncate text-xs text-ink-faint">{subtitle}</p>}</div>
          <button className="icon-btn -mr-2" onClick={onClose} aria-label="Close panel"><Icon name="x" size={18} /></button>
        </div>
        <div className="flex-1 overflow-y-auto px-6 py-5">{children}</div>
        {footer && <div className="border-t border-line px-6 py-3">{footer}</div>}
      </aside>
    </div>
  );
}

// Small "view all" link used in card headers
export function MoreLink({ to, children = "View all" }) {
  return <Link to={to} className="inline-flex items-center gap-1 text-xs font-medium text-accent-ink hover:underline">{children}<Icon name="arrowRight" size={13} /></Link>;
}
