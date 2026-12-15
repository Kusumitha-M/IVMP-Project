// CVE Explorer: look up any CVE (local NVD copy, optional on-demand NVD fetch) and browse the CVEs present in open findings.
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { ShapBars, TrendLine } from "../components/charts";
import Icon from "../components/icons";
import { Callout, Empty, ErrorBox, KV, Loading, PageHeader, Pill, Section } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtDate, fmtProb } from "../lib/format";

const cvssBand = (v) => (v >= 9 ? "Critical" : v >= 7 ? "High" : v >= 4 ? "Medium" : "Low");
const SOURCE = { observed_kev: "Observed in CISA KEV (P = 1.0)", model_blend: "0.7 × ML model + 0.3 × calibrated EPSS", model_only: "ML model only", fallback_epss: "Calibrated EPSS only", fallback_epss_raw: "Raw EPSS (no model)", fallback_heuristic: "Heuristic fallback" };

function Metric({ label, value, sub, band }) {
  return (
    <div className="rounded-xl border border-line bg-surface-2 p-4">
      <div className="eyebrow">{label}</div>
      <div className="mt-1.5 flex items-baseline gap-2"><span className="text-2xl font-semibold tracking-tight">{value}</span>{band && <span className="sev" data-band={band}>{band}</span>}</div>
      {sub && <div className="mt-1 text-xs text-ink-faint">{sub}</div>}
    </div>
  );
}

function CveResult({ cve }) {
  const e0 = cve.epss?.[0];
  const epssSeries = [...(cve.epss || [])].reverse().map((e) => ({ date: e.date, epss: e.epss }));
  return (
    <div className="space-y-4">
      <div className="card overflow-hidden p-0">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line bg-gradient-to-r from-accent/10 via-transparent to-transparent p-5">
          <div>
            <div className="eyebrow">Common Vulnerabilities and Exposures</div>
            <h2 className="mt-1 text-2xl font-semibold tracking-tight">{cve.cve_id}</h2>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {cve.kev ? <Pill tone="danger" icon="flame">CISA KEV · {cve.kev.date_added}{cve.kev.ransomware_use ? " · ransomware" : ""}</Pill> : <Pill icon="check">Not in CISA KEV</Pill>}
              {(cve.cwe_ids || []).map((c) => <Pill key={c} tone="violet">{c}</Pill>)}
              {cve.source === "stub" && <Pill tone="warn" icon="info">Not yet in local NVD copy</Pill>}
            </div>
          </div>
          {cve.open_findings_in_org > 0 && <Link className="btn-primary" to={`/findings?search=${cve.cve_id}&status=all`}><Icon name="bug" size={15} />{cve.open_findings_in_org} open finding{cve.open_findings_in_org === 1 ? "" : "s"}</Link>}
        </div>
        <div className="grid gap-3 p-5 sm:grid-cols-2 xl:grid-cols-4">
          <Metric label="CVSS base score" value={cve.cvss_score ?? "–"} band={cve.cvss_score ? cvssBand(cve.cvss_score) : null} sub={cve.cvss_vector || "no vector"} />
          <Metric label="EPSS (exploit probability)" value={e0 ? fmtProb(e0.epss) : "–"} sub={e0 ? `percentile ${(e0.percentile * 100).toFixed(1)} · ${e0.date}` : "no score"} />
          <Metric label="P (deployed model)" value={cve.prediction ? fmtProb(cve.prediction.p_final) : "–"} sub={cve.prediction ? SOURCE[cve.prediction.source] || cve.prediction.source : "not scored"} />
          <Metric label="Published" value={cve.published ? fmtDate(cve.published) : "–"} sub={`source: ${cve.source === "stub" ? "stub" : "NVD"}`} />
        </div>
        {cve.description && <p className="border-t border-line px-5 py-4 text-sm leading-relaxed text-ink-muted">{cve.description}</p>}
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Why the model scores it this way" icon="brain" subtitle={cve.prediction ? `SHAP contributions · ${cve.prediction.model_version}` : ""}>
          {cve.prediction?.top_factors?.length ? <ShapBars factors={cve.prediction.top_factors} />
            : <Empty icon="brain" compact title="No feature contributions">{cve.prediction?.source === "observed_kev" ? "Already exploited (KEV) – the model is not needed." : "The model did not score this CVE."}</Empty>}
        </Section>
        <Section title="EPSS history" icon="activity" subtitle="Daily FIRST EPSS scores stored locally">
          {epssSeries.length >= 2 ? <TrendLine data={epssSeries} dataKey="epss" name="EPSS" height={200} fmt={fmtProb} />
            : <Empty icon="activity" compact title="Not enough history">{epssSeries.length ? `One EPSS score stored (${epssSeries[0].date}).` : "No EPSS score stored."} A trend needs at least two dates.</Empty>}
        </Section>
      </div>
    </div>
  );
}

export default function CveExplorer() {
  const { can } = useAuth();
  const [sp, setSp] = useSearchParams();
  const id = (sp.get("id") || "").toUpperCase();
  const [q, setQ] = useState(id);
  const [cve, setCve] = useState(null);
  const [err, setErr] = useState(null);
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("");
  const preds = useApi(can("ml:read") ? "/ml/predictions?limit=500" : null);

  useEffect(() => {
    setQ(id); setCve(null); setErr(null);
    if (!id) return;
    if (!/^CVE-\d{4}-\d{4,}$/.test(id)) { setErr({ message: "Enter a CVE id like CVE-2021-44228" }); return; }
    setBusy(true);
    api(`/intel/cves/${id}`).then(setCve).catch(setErr).finally(() => setBusy(false));
  }, [id]);

  const rows = useMemo(() => (preds.data || []).filter((p) => !filter || p.cve_id.includes(filter.toUpperCase())), [preds.data, filter]);

  return (
    <div className="space-y-4">
      <PageHeader title="CVE Explorer" eyebrow="Vulnerability management" icon="search" subtitle="Look up any CVE: NVD severity, CISA KEV status, FIRST EPSS, and the platform's ML exploit-likelihood with its explanation." />
      <div className="card p-4">
        <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); setSp(q.trim() ? { id: q.trim().toUpperCase() } : {}); }} role="search">
          <div className="relative min-w-[260px] flex-1">
            <Icon name="search" size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
            <input className="input pl-9 font-mono" value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE-2021-44228" aria-label="CVE id" />
          </div>
          <button className="btn-primary" disabled={busy}>{busy ? "Looking up…" : "Look up"}</button>
        </form>
      </div>
      <ErrorBox error={err} />
      {busy && <div className="card"><Loading rows={5} /></div>}
      {cve && <CveResult cve={cve} />}
      {!id && !cve && <Callout tone="accent" icon="info">Tip: press <span className="kbd">Ctrl</span> <span className="kbd">K</span> anywhere and type a CVE id to jump straight here.</Callout>}

      {can("ml:read") && (
        <Section flush title="CVEs in your environment" icon="layers" subtitle="Every CVE in open findings, highest predicted exploit likelihood first"
          actions={<input className="input w-48" placeholder="Filter CVE…" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter CVEs" />}>
          {preds.loading && !preds.data ? <div className="p-5"><Loading /></div> : rows.length ? (
            <div className="table-wrap max-h-[520px] overflow-y-auto">
              <table>
                <thead className="sticky top-0 z-10"><tr>{["CVE", "CVSS", "EPSS", "P (deployed)", "KEV", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
                <tbody>{rows.map((p) => (
                  <tr key={p.cve_id} className={`row cursor-pointer ${p.cve_id === id ? "bg-accent/5" : ""}`} onClick={() => setSp({ id: p.cve_id })}>
                    <td className="td font-mono text-[13px] font-medium">{p.cve_id}</td>
                    <td className="td">{p.cvss_score ? <span className="sev num" data-band={cvssBand(p.cvss_score)}>{p.cvss_score.toFixed(1)}</span> : "–"}</td>
                    <td className="td num text-ink-muted">{p.epss_raw !== null && p.epss_raw !== undefined ? fmtProb(p.epss_raw) : "–"}</td>
                    <td className="td"><div className="flex items-center gap-2"><div className="h-1.5 w-20 overflow-hidden rounded-full bg-surface-3"><div className="h-full rounded-full bg-accent" style={{ width: `${Math.max(2, p.p_final * 100)}%` }} /></div><span className="num text-xs">{fmtProb(p.p_final)}</span></div></td>
                    <td className="td">{p.source === "observed_kev" ? <Pill tone="danger" icon="flame">KEV</Pill> : <span className="text-xs text-ink-faint">–</span>}</td>
                    <td className="td text-right"><Icon name="chevronRight" size={16} className="text-ink-faint" /></td>
                  </tr>))}</tbody>
              </table>
            </div>) : <div className="p-5"><Empty compact icon="search" title="No CVEs">{filter ? "No CVE matches the filter." : "No CVEs in open findings."}</Empty></div>}
        </Section>
      )}
    </div>
  );
}
