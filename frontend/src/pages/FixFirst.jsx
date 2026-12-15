import { Link } from "react-router-dom";
import Icon from "../components/icons";
import { BandBadge, Empty, ErrorBox, Loading, PageHeader, Pill, Status } from "../components/ui";
import { useApi } from "../lib/hooks";
import { BANDS, daysUntil } from "../lib/format";

export default function FixFirst() {
  const { data, error, loading, reload } = useApi("/findings/fix-first?limit=50");
  const counts = Object.fromEntries(BANDS.map((b) => [b, (data || []).filter((f) => f.risk_band === b).length]));
  const overdue = (data || []).filter((f) => { const d = daysUntil(f.due_date); return d !== null && d < 0; }).length;
  return (
    <div>
      <PageHeader title="Risk prioritisation" eyebrow="Threat intelligence" icon="target"
        subtitle="Fix First: highest contextual risk first, earlier SLA deadline breaks ties. Every item explains why it ranks where it does." />
      {data && data.length > 0 && (
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <span className="eyebrow mr-1">Top {data.length}</span>
          {BANDS.filter((b) => counts[b]).map((b) => <span key={b} className="sev" data-band={b}>{counts[b]} {b}</span>)}
          {overdue > 0 && <Pill tone="danger" icon="clock">{overdue} overdue</Pill>}
        </div>
      )}
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <div className="card"><Loading rows={8} /></div> : data && !data.length ? <Empty icon="target" title="No open findings">Import a scan to begin.</Empty> : data && (
        <ol className="space-y-2.5">
          {data.map((f) => {
            const d = daysUntil(f.due_date);
            return (
              <li key={f.id} className="card card-interactive flex flex-wrap items-start gap-4 p-4 sm:flex-nowrap">
                <div className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl text-sm font-bold num ${f.rank <= 3 ? "bg-gradient-to-br from-[rgb(var(--sev-critical))] to-[rgb(var(--sev-high))] text-white shadow-lift" : "bg-surface-3 text-ink-muted"}`}>{f.rank}</div>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link to={`/findings/${f.id}`} className="link text-[15px]">{f.cve_id || f.title}</Link>
                    <BandBadge band={f.risk_band} score={f.risk_score} /><Status value={f.status} />
                  </div>
                  <div className="mt-0.5 text-xs text-ink-faint">{f.package_name ? `${f.package_name} ${f.installed_version || ""} · ` : f.cve_id ? `${f.title} · ` : ""}{f.asset_name} ({f.asset_exposure})</div>
                  <ul className="mt-2.5 flex flex-wrap gap-1.5">{f.reasons.map((r) => <li key={r} className="chip"><Icon name="check" size={11} className="text-accent-ink" />{r}</li>)}</ul>
                </div>
                <div className="shrink-0 text-right">
                  {d === null ? <span className="text-xs text-ink-faint">no SLA</span> : d < 0
                    ? <Pill tone="danger" icon="clock">{-d} d overdue</Pill> : <Pill tone={d <= 7 ? "warn" : "neutral"} icon="clock">{d} d left</Pill>}
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}
