import { Link } from "react-router-dom";
import { BandBadge, ErrorBox, Loading, PageHeader, Section, Stat } from "../components/ui";
import { useApi } from "../lib/hooks";
import { BANDS, daysUntil, fmtDate } from "../lib/format";

function List({ items, overdue }) {
  if (!items.length) return <p className="text-sm text-ink-muted">None.</p>;
  return (
    <table className="w-full"><thead><tr><th className="th">Risk</th><th className="th">Vulnerability</th><th className="th">Asset</th><th className="th">Due</th></tr></thead>
      <tbody>{items.map((f) => { const d = daysUntil(f.due_date); return (
        <tr key={f.id}><td className="td"><BandBadge band={f.risk_band} score={f.risk_score} /></td><td className="td"><Link className="hover:underline" to={`/findings/${f.id}`}>{f.cve_id || f.title}</Link></td>
          <td className="td text-sm">{f.asset_name}</td><td className={`td num text-xs whitespace-nowrap ${overdue ? "text-red-800 font-medium" : ""}`}>{fmtDate(f.due_date)} ({overdue ? `⚠ ${-d} d overdue` : `${d} d`})</td></tr>); })}</tbody></table>
  );
}

export default function Sla() {
  const { data, error, loading, reload } = useApi("/sla");
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const breached = BANDS.reduce((s, b) => s + data.per_band[b].breached, 0);
  return (
    <div className="space-y-4">
      <PageHeader title="SLA monitoring" subtitle="Deadlines start at first detection: Critical 2 d · High 7 d · Medium 30 d · Low 90 d (configurable)" />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Breached (open past due)" value={breached} tone={breached ? "alert" : undefined} />
        <Stat label="Due within 7 days" value={BANDS.reduce((s, b) => s + data.per_band[b].due_7d, 0)} />
        <Stat label="Fixed on time" value={data.overall_compliance_pct === null ? "–" : `${data.overall_compliance_pct}%`} sub="of verified fixes" />
        <Stat label="Verified fixes" value={BANDS.reduce((s, b) => s + data.per_band[b].fixed, 0)} />
      </div>
      <Section title="Per band">
        <table className="w-full"><thead><tr>{["Band", "SLA (days)", "Open", "Breached", "Due ≤ 7 d", "Fixed", "On time", "Compliance", "MTTR (days)"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{BANDS.map((b) => { const r = data.per_band[b]; return (
            <tr key={b}><td className="td"><BandBadge band={b} /></td><td className="td num">{r.sla_days}</td><td className="td num">{r.open}</td>
              <td className={`td num ${r.breached ? "text-red-800 font-medium" : ""}`}>{r.breached}</td><td className="td num">{r.due_7d}</td><td className="td num">{r.fixed}</td>
              <td className="td num">{r.fixed_on_time}</td><td className="td num">{r.compliance_pct === null ? "–" : `${r.compliance_pct}%`}</td><td className="td num">{r.mttr_days ?? "–"}</td></tr>); })}</tbody></table>
      </Section>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Breached"><List items={data.breached} overdue /></Section>
        <Section title="Due in the next 7 days"><List items={data.upcoming} /></Section>
      </div>
    </div>
  );
}
