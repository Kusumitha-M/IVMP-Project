import { BandBars, TrendLine } from "../components/charts";
import { ErrorBox, Loading, PageHeader, Section, Stat } from "../components/ui";
import { download } from "../lib/api";
import { useApi } from "../lib/hooks";
import { fmtNum } from "../lib/format";

export default function Reports() {
  const { data, error, loading, reload } = useApi("/reports/summary");
  const trend = useApi("/reports/trend?days=90");
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  return (
    <div className="space-y-4">
      <PageHeader title="Reports & analytics" subtitle="Executive summary, exports and compliance evidence"
        actions={<>
          <button className="btn-primary" onClick={() => download("/reports/executive.pdf", `ivmp_executive_${stamp}.pdf`)}>Executive PDF</button>
          <button className="btn" onClick={() => download("/findings/export.csv?status=all", "ivmp_findings.csv")}>Findings CSV</button>
          <button className="btn" onClick={() => download("/reports/remediation.csv", "ivmp_remediation.csv")}>Remediation CSV</button>
        </>} />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
        <Stat label="Organisation risk" value={fmtNum(data.org_risk)} />
        <Stat label="Open findings" value={data.open_findings} />
        <Stat label="New (30 d)" value={data.new_last_30d} />
        <Stat label="Verified fixed (30 d)" value={data.fixed_last_30d} />
        <Stat label="Overdue" value={data.overdue} tone={data.overdue ? "alert" : undefined} />
        <Stat label="SLA compliance" value={data.sla_compliance_pct === null ? "–" : `${data.sla_compliance_pct}%`} />
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Open findings by band"><BandBars counts={data.band_counts} /></Section>
        <Section title="Open findings – 90 days" className="lg:col-span-2">{trend.data ? <TrendLine data={trend.data} /> : <Loading />}</Section>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Open risk (sum of scores) – 90 days">{trend.data ? <TrendLine data={trend.data} dataKey="risk_sum" name="Summed risk" /> : <Loading />}</Section>
        <Section title="Compliance mapping (evidence IVMP provides – not a certification)">
          <table className="w-full"><thead><tr><th className="th">Framework</th><th className="th">Control</th><th className="th">Evidence</th></tr></thead>
            <tbody>{data.compliance.map((c, i) => <tr key={i}><td className="td text-xs">{c.framework}</td><td className="td text-xs">{c.control}</td><td className="td text-xs text-ink-muted">{c.evidence}</td></tr>)}</tbody></table>
        </Section>
      </div>
    </div>
  );
}
