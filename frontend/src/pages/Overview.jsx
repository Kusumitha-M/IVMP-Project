import { Link } from "react-router-dom";
import { BandBars, Histogram, TrendLine } from "../components/charts";
import { BandBadge, ErrorBox, Loading, PageHeader, Section, Stat } from "../components/ui";
import { useApi } from "../lib/hooks";
import { fmtDateTime, fmtNum } from "../lib/format";

export default function Overview() {
  const { data, error, loading, reload } = useApi("/dashboard/overview?days=30");
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const t = data.totals;
  return (
    <div className="space-y-4">
      <PageHeader title="Security overview" subtitle={data.last_scan ? `Last scan: ${data.last_scan.filename} · ${fmtDateTime(data.last_scan.created_at)}` : "No scans imported yet"} />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
        <Stat label="Organisation risk" value={`${fmtNum(data.org_risk)}`} sub="0–100, aggregated over assets" />
        <Stat label="Open findings" value={t.open_findings} sub={`${t.unique_cves} unique CVEs`} />
        <Stat label="Critical" value={data.band_counts.Critical} sub="score ≥ 85 · SLA 2 days" tone={data.band_counts.Critical ? "alert" : undefined} />
        <Stat label="Known exploited (KEV)" value={t.kev_findings} sub="CISA KEV-listed findings" tone={t.kev_findings ? "alert" : undefined} />
        <Stat label="Overdue (SLA)" value={t.overdue} tone={t.overdue ? "alert" : undefined} />
        <Stat label="Assets" value={t.assets} sub={`${t.internet_facing_assets} internet-facing`} />
        <Stat label="Unclassified assets" value={t.unclassified_assets} sub="need criticality & exposure" />
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Open findings by risk band"><BandBars counts={data.band_counts} /></Section>
        <Section title="Open findings – last 30 days" className="lg:col-span-2"><TrendLine data={data.trend} /></Section>
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Fix first" className="lg:col-span-2" actions={<Link to="/fix-first" className="text-xs underline text-ink-muted">Full list</Link>}>
          <table className="w-full">
            <thead><tr><th className="th">Risk</th><th className="th">Vulnerability</th><th className="th">Asset</th><th className="th">Due</th></tr></thead>
            <tbody>
              {data.top_fix_first.map((f) => (
                <tr key={f.id} className="hover:bg-slate-50">
                  <td className="td"><BandBadge band={f.risk_band} score={f.risk_score} /></td>
                  <td className="td"><Link className="hover:underline" to={`/findings/${f.id}`}>{f.cve_id || f.title}</Link>
                    {f.package_name && <div className="text-xs text-ink-muted">{f.package_name} {f.installed_version}</div>}</td>
                  <td className="td">{f.asset_name}</td>
                  <td className="td num whitespace-nowrap">{f.due_date ? new Date(f.due_date).toLocaleDateString() : "–"}</td>
                </tr>
              ))}
              {!data.top_fix_first.length && <tr><td className="td text-ink-muted" colSpan={4}>No open findings.</td></tr>}
            </tbody>
          </table>
        </Section>
        <div className="space-y-4">
          <Section title="Risk score distribution"><Histogram data={data.score_histogram} /></Section>
          <Section title="Highest-risk assets">
            <ul className="space-y-1.5 text-sm">
              {data.top_assets.map((a) => (
                <li key={a.id} className="flex justify-between gap-2"><Link className="truncate hover:underline" to={`/assets/${a.id}`}>{a.name}</Link><span className="num">{fmtNum(a.risk_score)}</span></li>
              ))}
            </ul>
          </Section>
        </div>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Remediation pipeline">
          <div className="flex flex-wrap gap-4 text-sm">
            {["proposed", "approved", "in_progress", "resolved", "verified", "rejected"].map((s) => (
              <div key={s}><div className="text-xs text-ink-muted">{s.replace("_", " ")}</div><div className="text-lg font-semibold num">{data.remediation[s] || 0}</div></div>
            ))}
          </div>
        </Section>
        <Section title="Threat-intelligence feeds & model">
          <table className="w-full text-sm"><tbody>
            {data.feeds.map((f) => (
              <tr key={f.feed}><td className="td font-medium">{f.feed}</td><td className="td num">{f.records ?? "–"}</td>
                <td className="td text-ink-muted">{f.feed === "cves_local" ? "CVE records in database" : f.last_success ? fmtDateTime(f.last_success) : "never synced"}</td>
                <td className="td">{f.feed === "cves_local" ? "" : f.stale ? <span className="text-red-800">⚠ stale</span> : "✓ current"}</td></tr>
            ))}
            <tr><td className="td font-medium">ML model</td><td className="td" colSpan={3}>{data.model.version} {data.model.available ? "✓ loaded" : "⚠ fallback (no model)"}</td></tr>
          </tbody></table>
        </Section>
      </div>
    </div>
  );
}
