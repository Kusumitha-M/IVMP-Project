// Rescan & verification: a fix counts only when a later scan of the same asset no longer reports the finding.
// Data: per-scan import statistics (/scans), remediations awaiting rescan / verified, and verified-fixed findings.
import { Link } from "react-router-dom";
import { ScanOutcomeBars } from "../components/charts";
import Icon from "../components/icons";
import { BandBadge, Empty, ErrorBox, IconTile, MoreLink, PageHeader, PageSkeleton, Section, Status } from "../components/ui";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtAgo, fmtDateTime, fmtNum } from "../lib/format";

function Kpi({ icon, tone, label, value, sub }) {
  return (
    <div className="card flex items-center gap-4 p-5">
      <IconTile icon={icon} tone={tone} size="lg" />
      <div><div className="text-[13px] font-medium text-ink-muted">{label}</div><div className="text-3xl font-semibold tracking-tight">{value}</div>{sub && <div className="text-xs text-ink-faint">{sub}</div>}</div>
    </div>
  );
}

export default function Verification() {
  const { can } = useAuth();
  const scans = useApi("/scans?page=1&size=100");
  const awaiting = useApi(can("remediation:read") ? "/remediations?status=resolved&size=100" : null);
  const verified = useApi(can("remediation:read") ? "/remediations?status=verified&size=100" : null);
  const fixed = useApi(can("findings:read") ? "/findings?status=fixed&size=10&sort=-first_seen" : null);
  if (scans.loading && !scans.data) return <PageSkeleton />;
  if (scans.error) return <ErrorBox error={scans.error} onRetry={scans.reload} />;
  const done = scans.data.items.filter((s) => s.status === "completed");
  const sum = (k) => done.reduce((a, s) => a + (s.stats?.[k] || 0), 0);
  const chart = [...done].reverse().slice(-12).map((s) => ({ label: `#${s.id}`, title: `#${s.id} ${s.filename}`, new: s.stats.new || 0, verified_fixed: s.stats.verified_fixed || 0, reopened: s.stats.reopened || 0 }));
  const last = done[0];

  return (
    <div className="space-y-4">
      <PageHeader title="Rescan & verification" eyebrow="Remediation" icon="rescan"
        subtitle="Fixes are never marked done by hand: a finding becomes Fixed – and its remediation Verified – only when a later scan of the same asset no longer reports it."
        actions={can("scans:upload") && <Link to="/scans" className="btn-primary"><Icon name="upload" size={15} />Upload rescan</Link>} />
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi icon="shieldCheck" tone="success" label="Fixes verified by rescan" value={sum("verified_fixed")} sub={`across ${done.length} completed scan(s)`} />
        <Kpi icon="refresh" tone="warn" label="Re-opened after rescan" value={sum("reopened")} sub="fixed earlier, seen again" />
        <Kpi icon="clock" tone="info" label="Awaiting rescan" value={awaiting.data ? awaiting.data.total : "–"} sub="remediations marked resolved" />
        <Kpi icon="radar" tone="accent" label="Last scan" value={last ? fmtAgo(last.created_at) : "–"} sub={last ? `${last.filename}` : "no completed scans"} />
      </div>

      <Section title="Results per scan" icon="activity" subtitle="New findings, fixes verified and findings re-opened by each completed import (oldest → newest, last 12)">
        {chart.length ? <ScanOutcomeBars rows={chart} /> : <Empty icon="radar" title="No completed scans">Upload a scanner report to start verifying fixes.</Empty>}
      </Section>

      {can("remediation:read") && <div className="grid gap-4 lg:grid-cols-2">
        <Section flush title="Awaiting verification" icon="clock" subtitle="Marked resolved by an operator; the next rescan confirms or re-opens them">
          {awaiting.data?.items.length ? <ul className="divide-y divide-line">{awaiting.data.items.map((r) => (
            <li key={r.id} className="flex items-center gap-3 px-5 py-3"><Icon name="rescan" size={16} className="text-info-ink" />
              <div className="min-w-0 flex-1"><Link to={`/remediations/${r.id}`} className="link line-clamp-1">{r.title}</Link><div className="text-xs text-ink-faint">{r.open_finding_count} finding(s) still open · updated {fmtAgo(r.updated_at)}</div></div>
              <Status value={r.status} /></li>))}</ul>
            : <div className="p-5"><Empty compact icon="checkCircle" title="Nothing waiting">No remediation is waiting for a rescan.</Empty></div>}
        </Section>
        <Section flush title="Verified remediations" icon="shieldCheck" subtitle="Closed automatically after a clean rescan">
          {verified.data?.items.length ? <ul className="divide-y divide-line">{verified.data.items.map((r) => (
            <li key={r.id} className="flex items-center gap-3 px-5 py-3"><Icon name="checkCircle" size={16} className="text-success-ink" />
              <div className="min-w-0 flex-1"><Link to={`/remediations/${r.id}`} className="link line-clamp-1">{r.title}</Link><div className="text-xs text-ink-faint">−{fmtNum(r.risk_reduction)} risk · {r.finding_count} finding(s)</div></div>
              <Status value={r.status} /></li>))}</ul>
            : <div className="p-5"><Empty compact icon="shieldCheck" title="None verified yet">Apply an approved fix, mark it resolved, then upload a rescan.</Empty></div>}
        </Section>
      </div>}

      {can("findings:read") && <Section flush title="Recently verified fixes" icon="bug" actions={<MoreLink to="/findings?status=fixed">All fixed</MoreLink>}>
        {fixed.data?.items.length ? <div className="table-wrap"><table>
          <thead><tr><th className="th">Risk at fix</th><th className="th">Vulnerability</th><th className="th">Asset</th><th className="th">Verified fixed</th></tr></thead>
          <tbody>{fixed.data.items.map((f) => <tr key={f.id} className="row"><td className="td"><BandBadge band={f.risk_band} score={f.risk_score} /></td>
            <td className="td"><Link to={`/findings/${f.id}`} className="link">{f.cve_id || f.title}</Link></td><td className="td text-ink-muted">{f.asset_name}</td>
            <td className="td num text-xs text-ink-muted">{fmtDateTime(f.fixed_at)}</td></tr>)}</tbody></table></div>
          : <div className="p-5"><Empty compact icon="bug" title="No verified fixes yet" /></div>}
      </Section>}
    </div>
  );
}
