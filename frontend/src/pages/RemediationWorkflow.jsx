// Remediation workflow board: every remediation action in a column for its lifecycle stage (read from /remediations).
import { Link } from "react-router-dom";
import Icon from "../components/icons";
import { ErrorBox, IconTile, PageHeader, PageSkeleton, Pill } from "../components/ui";
import { useApi } from "../lib/hooks";
import { fmtNum, titleCase } from "../lib/format";
import { LIFECYCLE, STAGE } from "./Remediations";

function Card({ r }) {
  return (
    <Link to={`/remediations/${r.id}`} className="card card-interactive block p-3.5">
      <div className="flex items-start justify-between gap-2">
        <div className="line-clamp-2 text-sm font-medium leading-snug text-ink">{r.title}</div>
        <span className="num shrink-0 rounded-md bg-surface-3 px-1.5 py-0.5 text-[11px] font-semibold text-ink-muted" title="Priority">{fmtNum(r.priority, 0)}</span>
      </div>
      {r.details?.assets && <div className="mt-1 truncate text-xs text-ink-faint">{r.details.assets.join(", ")}</div>}
      <div className="mt-3 flex flex-wrap items-center gap-1.5">
        <Pill>{titleCase(r.action_type)}</Pill>
        {r.confidence === "verified" && <Pill tone="success" icon="shieldCheck">OSV</Pill>}
        {r.ticket_key && <Pill tone="info" icon="ticket">{r.ticket_key}</Pill>}
      </div>
      <div className="mt-3 flex items-center justify-between border-t border-line pt-2.5 text-xs text-ink-faint">
        <span className="flex items-center gap-1"><Icon name="trendDown" size={13} className="text-success-ink" />−{fmtNum(r.risk_reduction)} risk</span>
        <span className="num">{r.open_finding_count}/{r.finding_count} open</span>
      </div>
    </Link>
  );
}

export default function RemediationWorkflow() {
  const { data, error, loading, reload } = useApi("/remediations?size=500");
  if (loading && !data) return <PageSkeleton />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const items = data.items;
  const cols = [...LIFECYCLE, "rejected"].map((s) => ({ s, items: items.filter((r) => r.status === s) }));
  return (
    <div>
      <PageHeader title="Remediation workflow" eyebrow="Remediation" icon="workflow"
        subtitle="Every recommended action by lifecycle stage. Proposed → approved by a human → applied → resolved → verified automatically when a rescan no longer finds the issue."
        actions={<Link to="/remediations" className="btn"><Icon name="wrench" size={15} />List view</Link>} />
      {data.total > items.length && <p className="mb-3 text-xs text-ink-faint">Showing the {items.length} highest-priority of {data.total} actions.</p>}
      <div className="flex gap-4 overflow-x-auto pb-4">
        {cols.map(({ s, items: col }) => (
          <section key={s} className="flex w-[290px] shrink-0 flex-col rounded-2xl border border-line bg-surface-2/60 p-3" aria-label={STAGE[s].label}>
            <header className="mb-3 flex items-center gap-2.5 px-1">
              <IconTile icon={STAGE[s].icon} tone={STAGE[s].tone} size="sm" />
              <div className="min-w-0 flex-1"><h2 className="text-sm font-semibold">{STAGE[s].label}</h2><p className="text-[11px] text-ink-faint">{STAGE[s].sub}</p></div>
              <span className="num rounded-full bg-surface px-2 py-0.5 text-xs font-semibold text-ink-muted ring-1 ring-line">{col.length}</span>
            </header>
            <div className="flex max-h-[68vh] flex-col gap-2.5 overflow-y-auto pr-0.5">
              {col.length ? col.map((r) => <Card key={r.id} r={r} />) : <div className="rounded-xl border border-dashed border-line-strong/70 px-3 py-8 text-center text-xs text-ink-faint">Nothing here</div>}
            </div>
          </section>
        ))}
      </div>
    </div>
  );
}
