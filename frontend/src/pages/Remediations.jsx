import { useState } from "react";
import { Link } from "react-router-dom";
import Icon from "../components/icons";
import { Empty, ErrorBox, IconTile, Loading, PageHeader, Pagination, Pill, ProgressBar, Section, Status } from "../components/ui";
import { api, qs } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtNum, titleCase } from "../lib/format";
import { useToast } from "../lib/toast";

export const LIFECYCLE = ["proposed", "approved", "in_progress", "resolved", "verified"];
export const STAGE = {
  proposed: { label: "Proposed", sub: "awaiting approval", icon: "sparkles", tone: "accent" },
  approved: { label: "Approved", sub: "ready to schedule", icon: "checkCircle", tone: "violet" },
  in_progress: { label: "In progress", sub: "being applied", icon: "wrench", tone: "violet" },
  resolved: { label: "Awaiting rescan", sub: "marked resolved", icon: "rescan", tone: "info" },
  verified: { label: "Verified", sub: "confirmed by rescan", icon: "shieldCheck", tone: "success" },
  rejected: { label: "Rejected", sub: "not pursued", icon: "ban", tone: "neutral" },
};

export function LifecycleDots({ status }) {
  const idx = LIFECYCLE.indexOf(status);
  if (status === "rejected") return <span className="text-xs text-ink-faint">rejected</span>;
  return (
    <div className="flex items-center gap-1" aria-label={`Stage ${idx + 1} of ${LIFECYCLE.length}: ${STAGE[status]?.label}`} title={STAGE[status]?.label}>
      {LIFECYCLE.map((s, i) => (
        <span key={s} className={`h-1.5 rounded-full transition-all ${i <= idx ? "bg-accent" : "bg-surface-3"} ${i === idx ? "w-5" : "w-2.5"}`} />
      ))}
    </div>
  );
}

const CONF_TONE = { verified: "success", high: "success", medium: "warn", low: "neutral" };
const FILTERS = [["proposed,approved,in_progress,resolved", "Active"], ["proposed", "Awaiting approval"], ["approved,in_progress", "Approved / in progress"],
  ["resolved", "Awaiting rescan"], ["verified", "Verified"], ["rejected", "Rejected"], ["", "All"]];

export default function Remediations() {
  const { can } = useAuth();
  const toast = useToast();
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState(FILTERS[0][0]);
  const { data, error, loading, reload } = useApi(`/remediations${qs({ page, size: 50, status })}`);
  const stats = useApi("/remediations/stats/summary");
  const [selected, setSelected] = useState([]);
  const [sim, setSim] = useState(null);
  const [busy, setBusy] = useState(false);
  const toggle = (id) => setSelected(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  const simulate = async () => { try { setSim(await api("/remediations/what-if", { method: "POST", body: { remediation_ids: selected } })); } catch (e) { toast.error(e); } };
  const regenerate = async () => {
    setBusy(true);
    try { await api("/remediations/regenerate", { method: "POST" }); toast.success("Recommendations regenerated from current findings."); reload(); stats.reload(); } catch (e) { toast.error(e); }
    setBusy(false);
  };
  const by = stats.data?.by_status || {};
  const total = Object.entries(by).filter(([k]) => k !== "rejected").reduce((a, [, n]) => a + n, 0);
  const maxPrio = Math.max(1, ...(data?.items || []).map((r) => r.priority));
  const maxRed = Math.max(1, ...(data?.items || []).map((r) => r.risk_reduction));

  return (
    <div className="space-y-4">
      <PageHeader title="Remediation recommendations" eyebrow="Remediation" icon="wrench"
        subtitle="Grouped, version-verified fixes ranked by risk reduction per unit of effort. Recommendation-only: nothing runs without human approval."
        actions={<>
          {can("remediation:read") && <Link to="/remediation-workflow" className="btn"><Icon name="workflow" size={15} />Workflow board</Link>}
          {can("remediation:approve") && <button className="btn-primary" disabled={busy} onClick={regenerate}><Icon name="refresh" size={15} className={busy ? "animate-spin" : ""} />Regenerate</button>}
        </>} />

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {["proposed", "approved", "in_progress", "resolved", "verified", "rejected"].map((s) => (
          <button key={s} onClick={() => { setPage(1); setStatus(s); }} className={`card card-interactive p-4 text-left ${status === s ? "ring-2 ring-accent/40" : ""}`}>
            <div className="flex items-center justify-between"><IconTile icon={STAGE[s].icon} tone={STAGE[s].tone} size="sm" /><span className="text-2xl font-semibold tracking-tight">{stats.data ? by[s] || 0 : "…"}</span></div>
            <div className="mt-3 text-sm font-medium">{STAGE[s].label}</div><div className="text-xs text-ink-faint">{STAGE[s].sub}</div>
          </button>
        ))}
      </div>

      {stats.data && total > 0 && (
        <div className="card flex flex-wrap items-center gap-x-6 gap-y-3 p-4">
          <div className="min-w-[220px] flex-1">
            <div className="mb-1.5 flex items-center justify-between text-xs"><span className="font-medium text-ink-muted">Lifecycle progress</span><span className="num text-ink-faint">{by.verified || 0} of {total} actions verified by rescan</span></div>
            <div className="flex h-2.5 overflow-hidden rounded-full bg-surface-3">
              {LIFECYCLE.map((s) => <div key={s} className={`tone-${STAGE[s].tone} h-full transition-all duration-700`} style={{ width: `${(100 * (by[s] || 0)) / total}%`, background: "rgb(var(--c))", opacity: s === "verified" ? 1 : 0.55 }} title={`${STAGE[s].label}: ${by[s] || 0}`} />)}
            </div>
            <div className="mt-2 flex flex-wrap gap-3 text-[11px] text-ink-faint">{LIFECYCLE.map((s) => <span key={s} className="flex items-center gap-1"><span className={`tone-${STAGE[s].tone} h-2 w-2 rounded-sm`} style={{ background: "rgb(var(--c))" }} />{STAGE[s].label} {by[s] || 0}</span>)}</div>
          </div>
          <div className="text-right"><div className="text-2xl font-semibold">{stats.data.open_findings}</div><div className="text-xs text-ink-faint">open findings to address</div></div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <div className="flex flex-wrap gap-1 rounded-lg border border-line bg-surface p-1 shadow-card" role="radiogroup" aria-label="Status filter">
          {FILTERS.map(([v, l]) => <button key={l} role="radio" aria-checked={status === v} onClick={() => { setPage(1); setStatus(v); }}
            className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${status === v ? "bg-accent/10 text-accent-ink" : "text-ink-muted hover:bg-surface-3 hover:text-ink"}`}>{l}</button>)}
        </div>
        <button className="btn ml-auto" disabled={!selected.length} onClick={simulate}><Icon name="sparkles" size={15} />What-if: apply {selected.length || ""} selected</button>
      </div>

      {sim && <Section title="What-if simulation" icon="sparkles" actions={<button className="icon-btn" onClick={() => setSim(null)} aria-label="Close simulation"><Icon name="x" size={16} /></button>}>
        <div className="grid gap-4 md:grid-cols-3">
          <div className="rounded-xl bg-surface-2 p-4"><div className="eyebrow">Findings resolved</div><div className="mt-1 text-3xl font-semibold">{sim.findings_resolved}</div><div className="text-xs text-ink-faint">by {sim.remediations} action(s)</div></div>
          <div className="rounded-xl bg-surface-2 p-4"><div className="eyebrow">Open risk (sum)</div><div className="mt-1 flex items-baseline gap-2 text-3xl font-semibold"><span className="num">{sim.total_risk_after}</span><span className="text-sm font-normal text-ink-faint line-through">{sim.total_risk_before}</span></div>
            <ProgressBar value={sim.total_risk_after} max={sim.total_risk_before} tone="success" className="mt-2 h-1.5" label="Remaining risk" /></div>
          <div className="rounded-xl bg-surface-2 p-4"><div className="eyebrow">Organisation risk</div><div className="mt-1 text-3xl font-semibold">{fmtNum(sim.org_risk_after)}</div><div className="text-xs text-ink-faint">from {fmtNum(sim.org_risk_before)}</div></div>
        </div>
        <p className="mt-3 text-sm">Applying {sim.remediations} action(s) resolves <b>{sim.findings_resolved}</b> findings. Total open risk drops from <b className="num">{sim.total_risk_before}</b> to <b className="num">{sim.total_risk_after}</b> (<b className="text-success-ink">−{sim.total_risk_reduction_pct}%</b>); organisation risk {fmtNum(sim.org_risk_before)} → {fmtNum(sim.org_risk_after)}.</p>
      </Section>}

      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <div className="card"><Loading rows={8} /></div> : data && (
        <div className={`card overflow-hidden p-0 transition-opacity ${loading ? "opacity-60" : ""}`}>
          {data.items.length ? <div className="table-wrap"><table>
            <thead><tr><th className="th w-10"><span className="sr-only">Select</span></th><th className="th">Priority</th><th className="th">Recommended action</th><th className="th">Confidence</th><th className="th">Risk reduction</th><th className="th">Findings</th><th className="th">Lifecycle</th><th className="th">Status</th></tr></thead>
            <tbody>{data.items.map((r) => (
              <tr key={r.id} className={`row ${selected.includes(r.id) ? "bg-accent/5" : ""}`}>
                <td className="td"><input type="checkbox" className="h-4 w-4" aria-label={`select ${r.title}`} checked={selected.includes(r.id)} onChange={() => toggle(r.id)} /></td>
                <td className="td"><div className="flex items-center gap-2"><div className="flex h-8 w-1.5 items-end overflow-hidden rounded-full bg-surface-3"><div className="w-full rounded-full bg-gradient-to-t from-[rgb(var(--sev-high))] to-[rgb(var(--sev-critical))]" style={{ height: `${(100 * r.priority) / maxPrio}%` }} /></div><span className="num text-sm font-semibold">{fmtNum(r.priority, 1)}</span></div></td>
                <td className="td max-w-xl"><Link to={`/remediations/${r.id}`} className="link">{r.title}</Link>
                  <div className="mt-1 flex flex-wrap items-center gap-1.5"><Pill>{titleCase(r.action_type)}</Pill>{r.details?.assets && <span className="truncate text-xs text-ink-faint">{r.details.assets.join(", ")}</span>}</div></td>
                <td className="td"><Pill tone={CONF_TONE[r.confidence] || "neutral"} icon={r.confidence === "verified" ? "shieldCheck" : undefined}>{r.confidence === "verified" ? "Verified (OSV)" : titleCase(r.confidence)}</Pill></td>
                <td className="td"><div className="w-28"><div className="mb-1 num text-xs font-semibold">{fmtNum(r.risk_reduction)}</div><ProgressBar value={r.risk_reduction} max={maxRed} tone="success" label="Risk reduction" /></div></td>
                <td className="td num text-xs"><span className="font-semibold text-ink">{r.open_finding_count}</span><span className="text-ink-faint">/{r.finding_count} open</span></td>
                <td className="td"><LifecycleDots status={r.status} /></td>
                <td className="td"><Status value={r.status} /></td>
              </tr>))}</tbody></table></div>
            : <div className="p-6"><Empty icon="wrench" title="No recommendations in this view">Recommendations are generated automatically after each scan import.</Empty></div>}
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </div>
      )}
    </div>
  );
}
