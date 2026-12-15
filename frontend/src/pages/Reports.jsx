import { RiskArea, SeverityDonut, TrendLine } from "../components/charts";
import Icon from "../components/icons";
import { ErrorBox, PageHeader, PageSkeleton, Pill, Section, Stat } from "../components/ui";
import { download } from "../lib/api";
import { useApi } from "../lib/hooks";
import { fmtNum } from "../lib/format";
import { useToast } from "../lib/toast";

export default function Reports() {
  const toast = useToast();
  const { data, error, loading, reload } = useApi("/reports/summary");
  const trend = useApi("/reports/trend?days=90");
  if (loading && !data) return <PageSkeleton />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const get = async (path, name) => { try { await download(path, name); toast.success(`${name} downloaded.`); } catch (e) { toast.error(e); } };
  const skel = <div className="skeleton h-56" />;
  return (
    <div className="space-y-4">
      <PageHeader title="Reports & analytics" eyebrow="Reporting" icon="report" subtitle="Executive summary, exports and compliance evidence"
        actions={<>
          <button className="btn-primary" onClick={() => get("/reports/executive.pdf", `ivmp_executive_${stamp}.pdf`)}><Icon name="file" size={15} />Executive PDF</button>
          <button className="btn" onClick={() => get("/findings/export.csv?status=all", "ivmp_findings.csv")}><Icon name="download" size={15} />Findings CSV</button>
          <button className="btn" onClick={() => get("/reports/remediation.csv", "ivmp_remediation.csv")}><Icon name="download" size={15} />Remediation CSV</button>
        </>} />
      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-6">
        <Stat icon="gauge" label="Organisation risk" value={fmtNum(data.org_risk)} tone="violet" />
        <Stat icon="bug" label="Open findings" value={data.open_findings} tone="info" />
        <Stat icon="radar" label="New (30 d)" value={data.new_last_30d} tone="accent" />
        <Stat icon="shieldCheck" label="Verified fixed (30 d)" value={data.fixed_last_30d} tone="success" />
        <Stat icon="clock" label="Overdue" value={data.overdue} tone={data.overdue ? "alert" : "success"} />
        <Stat icon="timer" label="SLA compliance" value={data.sla_compliance_pct === null ? "–" : `${data.sla_compliance_pct}%`} tone="warn" />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Section title="Open findings by band" icon="pie"><SeverityDonut counts={data.band_counts} height={190} /></Section>
        <Section title="Open findings – 90 days" icon="activity" className="xl:col-span-2">{trend.data ? <TrendLine data={trend.data} height={250} /> : skel}</Section>
      </div>
      <div className="grid gap-4 xl:grid-cols-2">
        <Section title="Organisation risk – 90 days" icon="gauge" subtitle="Reconstructed from first-seen / verified-fix dates using current scores">{trend.data ? <RiskArea data={trend.data} threshold={{ y: 85, label: "Critical 85" }} /> : skel}</Section>
        <Section title="Open risk (sum of scores) – 90 days" icon="layers">{trend.data ? <TrendLine data={trend.data} dataKey="risk_sum" name="Summed risk" height={240} /> : skel}</Section>
      </div>
      <div>
        <Section flush title="Compliance mapping" icon="shieldCheck" subtitle="Evidence IVMP provides – not a certification">
          <div className="table-wrap"><table><thead><tr><th className="th">Framework</th><th className="th">Control</th><th className="th">Evidence</th></tr></thead>
            <tbody>{data.compliance.map((c, i) => <tr key={i} className="row"><td className="td"><Pill tone="violet">{c.framework}</Pill></td><td className="td text-xs font-medium">{c.control}</td><td className="td text-xs text-ink-muted">{c.evidence}</td></tr>)}</tbody></table></div>
        </Section>
      </div>
    </div>
  );
}
