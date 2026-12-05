import { BAND_COLOR, BAND_TEXT, titleCase } from "../lib/format";

export function BandBadge({ band, score }) {
  if (!band) return null;
  return (
    <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-medium num"
      style={{ background: BAND_COLOR[band], color: BAND_TEXT[band] }} title={`Risk band ${band}`}>
      {score !== undefined && score !== null ? `${Number(score).toFixed(1)} · ` : ""}{band}
    </span>
  );
}

const STATUS_STYLE = {
  new: "bg-sky-50 text-sky-800 border-sky-200", open: "bg-sky-50 text-sky-800 border-sky-200",
  in_progress: "bg-indigo-50 text-indigo-800 border-indigo-200", reopened: "bg-amber-50 text-amber-900 border-amber-300",
  fixed: "bg-emerald-50 text-emerald-800 border-emerald-200", verified: "bg-emerald-50 text-emerald-800 border-emerald-200",
  accepted_risk: "bg-slate-100 text-slate-700 border-slate-300", false_positive: "bg-slate-100 text-slate-600 border-slate-300",
  proposed: "bg-slate-50 text-slate-800 border-slate-300", approved: "bg-indigo-50 text-indigo-800 border-indigo-200",
  resolved: "bg-teal-50 text-teal-800 border-teal-200", rejected: "bg-slate-100 text-slate-500 border-slate-300",
  completed: "bg-emerald-50 text-emerald-800 border-emerald-200", failed: "bg-red-50 text-red-800 border-red-200",
  processing: "bg-indigo-50 text-indigo-800 border-indigo-200", queued: "bg-slate-50 text-slate-700 border-slate-300",
  pending: "bg-amber-50 text-amber-900 border-amber-300", expired: "bg-slate-100 text-slate-500 border-slate-300",
  unclassified: "bg-amber-50 text-amber-900 border-amber-300", active: "bg-emerald-50 text-emerald-800 border-emerald-200",
  decommissioned: "bg-slate-100 text-slate-500 border-slate-300", quarantined: "bg-red-50 text-red-800 border-red-200",
};
export function Status({ value }) {
  return <span className={`inline-block rounded border px-1.5 py-0.5 text-xs ${STATUS_STYLE[value] || "bg-slate-50 border-slate-200"}`}>{titleCase(value)}</span>;
}

export function Stat({ label, value, sub, tone }) {
  return (
    <div className="card">
      <div className="text-xs text-ink-muted">{label}</div>
      <div className={`mt-1 text-2xl font-semibold ${tone === "alert" ? "text-red-800" : ""}`}>{value}</div>
      {sub && <div className="mt-0.5 text-xs text-ink-muted">{sub}</div>}
    </div>
  );
}

export function Loading({ label = "Loading…" }) {
  return <div className="p-6 text-sm text-ink-muted" role="status">{label}</div>;
}

export function ErrorBox({ error, onRetry }) {
  if (!error) return null;
  return (
    <div className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-900" role="alert">
      <span className="font-medium">Error{error.status ? ` ${error.status}` : ""}: </span>{error.message}
      {onRetry && <button className="ml-3 underline" onClick={onRetry}>Retry</button>}
    </div>
  );
}

export function Empty({ children }) {
  return <div className="rounded-md border border-dashed border-black/15 p-6 text-center text-sm text-ink-muted">{children}</div>;
}

export function Pagination({ page, size, total, onPage }) {
  const pages = Math.max(1, Math.ceil(total / size));
  return (
    <div className="flex items-center justify-between px-1 py-2 text-xs text-ink-muted">
      <span className="num">{total} item{total === 1 ? "" : "s"}</span>
      <div className="flex items-center gap-2">
        <button className="btn" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</button>
        <span className="num">Page {page} / {pages}</span>
        <button className="btn" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
      </div>
    </div>
  );
}

export function Section({ title, actions, children, className = "" }) {
  return (
    <section className={`card ${className}`}>
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="text-sm font-semibold">{title}</h2>
        {actions}
      </div>
      {children}
    </section>
  );
}

export function KV({ items }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-sm">
      {items.filter(Boolean).map(([k, v]) => (
        <div key={k} className="contents"><dt className="text-ink-muted">{k}</dt><dd className="break-words">{v ?? "–"}</dd></div>
      ))}
    </dl>
  );
}

export function PageHeader({ title, subtitle, actions }) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div><h1 className="h1">{title}</h1>{subtitle && <p className="text-sm text-ink-muted">{subtitle}</p>}</div>
      {actions && <div className="flex gap-2">{actions}</div>}
    </div>
  );
}

export function Modal({ title, onClose, children }) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/30 p-4" role="dialog" aria-modal="true" aria-label={title}>
      <div className="w-full max-w-lg rounded-lg bg-white p-5 shadow-xl">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="font-semibold">{title}</h2>
          <button className="text-ink-muted hover:text-ink" onClick={onClose} aria-label="Close">✕</button>
        </div>
        {children}
      </div>
    </div>
  );
}
