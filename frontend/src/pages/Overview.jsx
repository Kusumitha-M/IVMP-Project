import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AssetStackedBars, CvssHistogram, DiscoveryChart, EpssCvssScatter, ProgressRing, RiskArea, SeverityDonut, TierBars } from "../components/charts";
import Icon from "../components/icons";
import { BandBadge, CountUp, ErrorBox, IconTile, MoreLink, PageHeader, PageSkeleton, Section, Segmented, Sparkline } from "../components/ui";
import { download } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { bandFor, daysUntil, fmtAgo, fmtDateTime, fmtProb, titleCase } from "../lib/format";
import { usePalette } from "../lib/theme";

const OPEN = ["new", "open", "in_progress", "reopened"];

// Change across the selected window, from the reconstructed daily series (null when there is no history to compare).
function change(trend, key, digits = 0) {
  if (!trend || trend.length < 2) return null;
  const d = Number(trend[trend.length - 1][key]) - Number(trend[0][key]);
  return Number(d.toFixed(digits));
}

function KpiCard({ to, icon, tone, label, value, decimals = 0, description, delta, goodWhen = "down", days, spark, sparkColor, highlight, suffix }) {
  const neutral = goodWhen === "none";
  const good = delta === null || delta === 0 || neutral ? null : goodWhen === "down" ? delta < 0 : delta > 0;
  return (
    <Link to={to} className={`card card-interactive group relative flex flex-col overflow-hidden p-5 ${highlight ? "ring-1 ring-[rgb(var(--sev-critical)/.35)]" : ""}`}
      aria-label={`${label}: ${value}. ${description}`}>
      <span className={`tone-${tone} pointer-events-none absolute inset-x-0 top-0 h-[3px]`} style={{ background: "linear-gradient(90deg, rgb(var(--c)), rgb(var(--c) / .15))" }} />
      {highlight && <span className="pointer-events-none absolute -right-10 -top-10 h-32 w-32 rounded-full opacity-60 blur-2xl" style={{ background: "rgb(var(--sev-critical) / .18)" }} />}
      <div className="flex items-start justify-between gap-3">
        <IconTile icon={icon} tone={tone} />
        <Icon name="arrowUpRight" size={16} className="text-ink-faint opacity-0 transition group-hover:opacity-100" />
      </div>
      <div className="mt-4 text-[13px] font-medium text-ink-muted">{label}</div>
      <div className="mt-1 text-[32px] font-semibold leading-none tracking-tight text-ink"><CountUp value={value} decimals={decimals} suffix={suffix} /></div>
      <div className="mt-2 min-h-[2rem] text-xs leading-snug text-ink-faint">{description}</div>
      <div className="mt-3 flex items-end justify-between gap-3">
        {delta === null ? <span className="text-[11px] text-ink-faint">No history yet</span> : (
          <span className={`pill tone-${neutral ? "accent" : good === null ? "neutral" : good ? "success" : "danger"}`} title={`Change over the last ${days} days`}>
            <Icon name={delta > 0 ? "trendUp" : delta < 0 ? "trendDown" : "activity"} size={12} />
            {delta === 0 ? "no change" : `${delta > 0 ? "+" : ""}${delta}`}<span className="font-normal opacity-80">· {days} d</span>
          </span>
        )}
        <div className="w-24 shrink-0">{spark && <Sparkline values={spark} color={sparkColor} height={32} />}</div>
      </div>
    </Link>
  );
}

function AttentionStrip({ data }) {
  const t = data.totals;
  const items = [
    t.kev_findings > 0 && { to: "/findings?kev=true", icon: "flame", tone: "danger", text: `${t.kev_findings} known-exploited (CISA KEV) finding${t.kev_findings === 1 ? "" : "s"} open` },
    t.overdue > 0 && { to: "/findings?overdue=true", icon: "clock", tone: "warn", text: `${t.overdue} finding${t.overdue === 1 ? "" : "s"} past SLA` },
    t.unclassified_assets > 0 && { to: "/assets?status=unclassified", icon: "server", tone: "info", text: `${t.unclassified_assets} asset${t.unclassified_assets === 1 ? "" : "s"} need business context` },
  ].filter(Boolean);
  if (!items.length) return null;
  return (
    <div className="mb-6 flex flex-wrap items-center gap-2">
      <span className="eyebrow mr-1">Needs attention</span>
      {items.map((i) => (
        <Link key={i.to} to={i.to} className={`pill tone-${i.tone} px-3 py-1 text-[13px] transition hover:brightness-110`}><Icon name={i.icon} size={14} />{i.text}<Icon name="arrowRight" size={13} /></Link>
      ))}
    </div>
  );
}

const PIPELINE = [["proposed", "Proposed", "accent"], ["approved", "Approved", "violet"], ["in_progress", "In progress", "violet"], ["resolved", "Awaiting rescan", "info"], ["verified", "Verified", "success"], ["rejected", "Rejected", "neutral"]];

export default function Overview() {
  const { can } = useAuth();
  const pal = usePalette();
  const nav = useNavigate();
  const [days, setDays] = useState(30);
  const { data, error, loading, reload } = useApi(`/dashboard/overview?days=${days}`);
  const preds = useApi(can("ml:read") ? "/ml/predictions?limit=500" : null);
  if (loading && !data) return <PageSkeleton />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;

  const t = data.totals, tr = data.trend, sc = data.status_counts || {};
  const total = Object.entries(sc).filter(([s]) => s !== "false_positive").reduce((a, [, n]) => a + n, 0);
  const fixed = sc.fixed || 0;
  const openAll = OPEN.reduce((a, s) => a + (sc[s] || 0), 0);
  const series = (k) => tr.map((d) => d[k]);
  const riskBand = bandFor(data.org_risk);
  const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const mlPreds = preds.data || [];

  return (
    <div>
      <PageHeader title="Security overview" eyebrow="Overview"
        subtitle={data.last_scan ? `Last scan ${data.last_scan.filename} · ${fmtDateTime(data.last_scan.created_at)}` : "No scans imported yet – upload a scanner report to begin."}
        actions={<>
          <Segmented label="Time range" value={days} onChange={setDays} options={[[7, "7 d"], [30, "30 d"], [90, "90 d"]]} />
          <button className="btn" onClick={reload} aria-label="Refresh dashboard"><Icon name="refresh" size={15} className={loading ? "animate-spin" : ""} /><span className="hidden sm:inline">Refresh</span></button>
          {can("reports:read") && <button className="btn-primary" onClick={() => download("/reports/executive.pdf", `ivmp_executive_${stamp}.pdf`)}><Icon name="download" size={15} />Executive report</button>}
        </>} />

      <AttentionStrip data={data} />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6">
        <KpiCard to="/findings?status=all" icon="layers" tone="accent" label="Total vulnerabilities" value={total} days={days}
          description={`All findings recorded · ${t.unique_cves} unique CVEs open`} delta={change(tr, "total")} goodWhen="none" spark={series("total")} sparkColor={pal.accent} />
        <KpiCard to="/findings?band=Critical" icon="flame" tone="danger" label="Critical" value={data.band_counts.Critical} days={days} highlight={data.band_counts.Critical > 0}
          description="Open · risk ≥ 85 · fix within 2 days" delta={change(tr, "Critical")} spark={series("Critical")} sparkColor={pal.severity.Critical} />
        <KpiCard to="/findings?band=High" icon="alert" tone="warn" label="High risk" value={data.band_counts.High} days={days}
          description="Open · risk 65–84 · fix within 7 days" delta={change(tr, "High")} spark={series("High")} sparkColor={pal.severity.High} />
        <KpiCard to="/findings?status=fixed" icon="shieldCheck" tone="success" label="Remediated" value={fixed} days={days}
          description="Fixes verified by a later rescan" delta={change(tr, "fixed_total")} goodWhen="up" spark={series("fixed_total")} sparkColor={pal.success} />
        <KpiCard to="/findings" icon="bug" tone="info" label="Open vulnerabilities" value={t.open_findings} days={days}
          description={`${t.assets} assets · ${t.internet_facing_assets} internet-facing`} delta={change(tr, "open")} spark={series("open")} sparkColor={pal.series[0]} />
        <KpiCard to="/fix-first" icon="gauge" tone={riskBand === "Low" ? "success" : riskBand === "Medium" ? "warn" : "danger"} label="Security risk score" value={data.org_risk} decimals={1} days={days}
          description={`${riskBand} · 0–100, aggregated over assets`} delta={change(tr, "org_risk", 1)} spark={series("org_risk")} sparkColor={pal.severity[riskBand]} />
      </div>
      <p className="mt-2 text-[11px] text-ink-faint">Trends and sparklines are rebuilt from each finding's first-seen and verified-fix dates using today's risk scores; no score history is invented.</p>

      <div className="mt-6 grid gap-4 xl:grid-cols-3">
        <Section className="xl:col-span-2" title="Security risk trend" icon="activity" subtitle={`Organisation risk score per day · last ${days} days`}
          actions={<BandBadge band={riskBand} score={data.org_risk} />}>
          <RiskArea data={tr} threshold={{ y: 85, label: "Critical 85" }} height={260} />
        </Section>
        <Section title="Severity distribution" icon="pie" subtitle="Open findings by risk band · click to filter">
          <SeverityDonut counts={data.band_counts} onSelect={(b) => nav(`/findings?band=${b}`)} height={210} />
        </Section>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Section className="xl:col-span-2" title="Vulnerability discovery timeline" icon="radar" subtitle="Findings first detected vs. fixes verified by rescan, per day">
          <DiscoveryChart data={tr} height={330} />
        </Section>
        <Section title="Remediation progress" icon="checkCircle" subtitle="Resolved (verified fixed) vs. still open" actions={can("remediation:read") && <MoreLink to="/remediations" />}>
          <div className="flex flex-col items-center gap-5">
            <ProgressRing value={fixed} total={fixed + openAll} label="resolved" />
            <div className="grid w-full grid-cols-2 gap-2 text-center">
              <div className="rounded-lg bg-surface-2 p-2"><div className="text-lg font-semibold text-success-ink">{fixed}</div><div className="text-[11px] text-ink-faint">Resolved</div></div>
              <div className="rounded-lg bg-surface-2 p-2"><div className="text-lg font-semibold">{openAll}</div><div className="text-[11px] text-ink-faint">Unresolved</div></div>
            </div>
            <ul className="w-full space-y-1.5">
              {PIPELINE.map(([k, label, tone]) => (
                <li key={k} className="flex items-center justify-between text-xs">
                  <span className={`pill pill-dot tone-${tone}`}>{label}</span><span className="num font-semibold">{data.remediation[k] || 0}</span>
                </li>
              ))}
            </ul>
            <p className="-mt-2 self-start text-[11px] text-ink-faint">Remediation actions by workflow status.</p>
          </div>
        </Section>
      </div>

      <div className="mt-4 grid gap-4 xl:grid-cols-2">
        <Section title="CVSS score distribution" icon="sliders" subtitle="Open findings per CVSS point, coloured by CVSS rating · click a bar to filter">
          <CvssHistogram cvss={data.cvss} onSelect={(b) => nav(`/findings?cvss_min=${b.from}&cvss_max=${b.to === 10 ? 10 : (b.to - 0.1).toFixed(1)}`)} />
        </Section>
        <Section title="Top vulnerable assets" icon="server" subtitle="Assets with the most open findings, split by risk band" actions={<MoreLink to="/assets" />}>
          <AssetStackedBars rows={data.top_assets_by_findings} onSelect={(d) => nav(`/assets/${d.id}`)} />
        </Section>
      </div>

      {can("ml:read") && (
        <div className="mt-4 grid gap-4 xl:grid-cols-3">
          <Section title="ML threat prediction" icon="brain" subtitle="CVEs by predicted P(listed in CISA KEV ≤ 30 d)" actions={<MoreLink to="/ml">Analysis</MoreLink>}>
            {preds.loading && !preds.data ? <div className="skeleton h-48" /> : <>
              <TierBars preds={mlPreds} onSelect={() => nav("/ml")} />
              {mlPreds.length > 0 && <div className="mt-5">
                <div className="eyebrow mb-2">Highest predicted</div>
                <ul className="space-y-1">
                  {mlPreds.slice(0, 4).map((p) => (
                    <li key={p.cve_id}><Link to={`/cves?id=${p.cve_id}`} className="flex items-center justify-between rounded-md px-2 py-1.5 text-sm hover:bg-surface-2">
                      <span className="font-medium">{p.cve_id}</span>
                      <span className={`pill ${p.source === "observed_kev" ? "tone-danger" : "tone-accent"}`}>{p.source === "observed_kev" ? "KEV" : fmtProb(p.p_final)}</span>
                    </Link></li>
                  ))}
                </ul>
              </div>}
            </>}
          </Section>
          <Section className="xl:col-span-2" title="Exploit probability vs. severity" icon="sparkles" subtitle="EPSS (likelihood of exploitation) against CVSS (severity) for each CVE in open findings">
            {preds.loading && !preds.data ? <div className="skeleton h-72" /> : <EpssCvssScatter preds={mlPreds} height={290} onSelect={(d) => nav(`/cves?id=${d.cve_id}`)} />}
          </Section>
        </div>
      )}

      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <Section className="xl:col-span-2" flush title="Fix first" icon="target" subtitle="Highest risk first; earlier SLA deadline breaks ties" actions={<MoreLink to="/fix-first">Full list</MoreLink>}>
          <div className="table-wrap">
            <table>
              <thead><tr><th className="th">Risk</th><th className="th">Vulnerability</th><th className="th">Asset</th><th className="th">SLA</th></tr></thead>
              <tbody>
                {data.top_fix_first.slice(0, 8).map((f) => {
                  const d = daysUntil(f.due_date);
                  return (
                    <tr key={f.id} className="row">
                      <td className="td"><BandBadge band={f.risk_band} score={f.risk_score} /></td>
                      <td className="td"><Link className="link" to={`/findings/${f.id}`}>{f.cve_id || f.title}</Link>
                        {f.package_name && <div className="text-xs text-ink-faint">{f.package_name} {f.installed_version}</div>}</td>
                      <td className="td text-ink-muted">{f.asset_name}</td>
                      <td className="td whitespace-nowrap">{d === null ? "–" : d < 0 ? <span className="pill tone-danger"><Icon name="clock" size={12} />{-d} d overdue</span> : <span className="text-xs text-ink-muted num">{d} d left</span>}</td>
                    </tr>
                  );
                })}
                {!data.top_fix_first.length && <tr><td className="td text-ink-faint" colSpan={4}>No open findings.</td></tr>}
              </tbody>
            </table>
          </div>
        </Section>
        <Section title="Intelligence & model health" icon="database" actions={can("intel:read") && <MoreLink to="/intel">Feeds</MoreLink>}>
          <ul className="space-y-2.5">
            {data.feeds.map((f) => {
              const local = f.feed === "cves_local";
              const tone = local ? "accent" : f.last_error ? "danger" : f.stale ? "warn" : "success";
              return (
                <li key={f.feed} className="flex items-center gap-3">
                  <span className={`tone-${tone} h-2 w-2 shrink-0 rounded-full`} style={{ background: "rgb(var(--c))", boxShadow: "0 0 0 3px rgb(var(--c) / .18)" }} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-medium">{local ? "CVE records (local NVD)" : f.feed.toUpperCase()}</div>
                    <div className="text-[11px] text-ink-faint">{local ? "stored in the database" : f.last_success ? `synced ${fmtAgo(f.last_success)}` : "never synced"}{!local && f.stale ? " · stale" : ""}</div>
                  </div>
                  <span className="num text-xs text-ink-muted">{f.records?.toLocaleString() ?? "–"}</span>
                </li>
              );
            })}
            <li className="flex items-center gap-3 border-t border-line pt-3">
              <span className={`tone-${data.model.available ? "success" : "warn"} h-2 w-2 shrink-0 rounded-full`} style={{ background: "rgb(var(--c))", boxShadow: "0 0 0 3px rgb(var(--c) / .18)" }} />
              <div className="min-w-0 flex-1"><div className="text-sm font-medium">ML model</div><div className="truncate text-[11px] text-ink-faint">{data.model.version}</div></div>
              <span className={`pill tone-${data.model.available ? "success" : "warn"}`}>{data.model.available ? titleCase(data.model.algorithm || "loaded") : "fallback"}</span>
            </li>
          </ul>
        </Section>
      </div>
    </div>
  );
}
