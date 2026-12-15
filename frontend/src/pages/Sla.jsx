import { Link } from "react-router-dom";
import { HBars } from "../components/charts";
import Icon from "../components/icons";
import { BandBadge, Empty, ErrorBox, PageHeader, PageSkeleton, ProgressBar, Section, Stat } from "../components/ui";
import { useApi } from "../lib/hooks";
import { BANDS, daysUntil, fmtDate } from "../lib/format";

function List({ items, overdue }) {
  if (!items.length) return <div className="p-5"><Empty compact icon={overdue ? "checkCircle" : "clock"} title={overdue ? "No breaches" : "Nothing due"}>None.</Empty></div>;
  return (
    <div className="table-wrap"><table><thead><tr><th className="th">Risk</th><th className="th">Vulnerability</th><th className="th">Asset</th><th className="th">Due</th></tr></thead>
      <tbody>{items.map((f) => { const d = daysUntil(f.due_date); return (
        <tr key={f.id} className="row"><td className="td"><BandBadge band={f.risk_band} score={f.risk_score} /></td><td className="td"><Link className="link" to={`/findings/${f.id}`}>{f.cve_id || f.title}</Link></td>
          <td className="td text-ink-muted">{f.asset_name}</td>
          <td className="td whitespace-nowrap text-xs"><span className="num text-ink-muted">{fmtDate(f.due_date)}</span> {overdue ? <span className="pill tone-danger ml-1">{-d} d overdue</span> : <span className="pill tone-warn ml-1">{d} d</span>}</td></tr>); })}</tbody></table></div>
  );
}

export default function Sla() {
  const { data, error, loading, reload } = useApi("/sla");
  if (loading && !data) return <PageSkeleton />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const pb = data.per_band;
  const breached = BANDS.reduce((s, b) => s + pb[b].breached, 0);
  const mttr = BANDS.filter((b) => pb[b].mttr_days !== null).map((b) => ({ name: b, value: pb[b].mttr_days }));
  return (
    <div className="space-y-4">
      <PageHeader title="SLA monitoring" eyebrow="Remediation" icon="timer" subtitle="Deadlines start at first detection: Critical 2 d · High 7 d · Medium 30 d · Low 90 d (configurable in Settings)." />
      <div className="grid grid-cols-2 gap-4 md:grid-cols-4">
        <Stat icon="alert" label="Breached (open past due)" value={breached} tone={breached ? "alert" : "success"} />
        <Stat icon="clock" label="Due within 7 days" value={BANDS.reduce((s, b) => s + pb[b].due_7d, 0)} tone="warn" />
        <Stat icon="checkCircle" label="Fixed on time" value={data.overall_compliance_pct === null ? "–" : `${data.overall_compliance_pct}%`} sub="of verified fixes" tone="success" />
        <Stat icon="shieldCheck" label="Verified fixes" value={BANDS.reduce((s, b) => s + pb[b].fixed, 0)} tone="accent" />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Section flush className="xl:col-span-2" title="Per risk band" icon="layers">
          <div className="table-wrap"><table><thead><tr>{["Band", "SLA", "Open", "Breached", "Due ≤ 7 d", "Fixed", "On time", "Compliance", "MTTR"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
            <tbody>{BANDS.map((b) => { const r = pb[b]; return (
              <tr key={b} className="row"><td className="td"><BandBadge band={b} /></td><td className="td num">{r.sla_days} d</td><td className="td num">{r.open}</td>
                <td className={`td num ${r.breached ? "font-semibold text-danger-ink" : ""}`}>{r.breached}</td><td className="td num">{r.due_7d}</td><td className="td num">{r.fixed}</td>
                <td className="td num">{r.fixed_on_time}</td>
                <td className="td">{r.compliance_pct === null ? <span className="text-ink-faint">–</span> : <div className="flex w-28 items-center gap-2"><ProgressBar value={r.compliance_pct} tone={r.compliance_pct >= 90 ? "success" : r.compliance_pct >= 70 ? "warn" : "danger"} label={`${b} compliance`} /><span className="num text-xs">{r.compliance_pct}%</span></div>}</td>
                <td className="td num">{r.mttr_days !== null ? `${r.mttr_days} d` : "–"}</td></tr>); })}</tbody></table></div>
        </Section>
        <Section title="Mean time to remediate" icon="timer" subtitle="Days from first detection to verified fix">
          {mttr.length ? <HBars rows={mttr} fmt={(v) => `${Number(v).toFixed(1)} d`} nameWidth={70} caption="MTTR (days)" columns={[{ key: "name", label: "Band" }, { key: "value", label: "MTTR" }]} />
            : <Empty compact icon="timer" title="No verified fixes yet" />}
        </Section>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section flush title="Breached" icon="alert"><List items={data.breached} overdue /></Section>
        <Section flush title="Due in the next 7 days" icon="clock"><List items={data.upcoming} /></Section>
      </div>
      <p className="flex items-center gap-1.5 text-xs text-ink-faint"><Icon name="info" size={13} />Compliance and MTTR count only fixes verified by a rescan.</p>
    </div>
  );
}
