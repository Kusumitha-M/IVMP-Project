import { useState } from "react";
import { ShapBars } from "../components/charts";
import { ErrorBox, KV, Loading, PageHeader, Section } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtDateTime, fmtPct } from "../lib/format";

export default function Intel() {
  const { can } = useAuth();
  const feeds = useApi("/intel/feeds");
  const movers = useApi("/intel/epss-movers");
  const [q, setQ] = useState("");
  const [cve, setCve] = useState(null);
  const [err, setErr] = useState(null);
  const [msg, setMsg] = useState(null);
  const lookup = async (e) => {
    e.preventDefault(); setErr(null); setCve(null);
    if (!/^CVE-\d{4}-\d{4,}$/i.test(q.trim())) { setErr({ message: "Enter a CVE id like CVE-2021-44228" }); return; }
    try { setCve(await api(`/intel/cves/${q.trim().toUpperCase()}`)); } catch (e2) { setErr(e2); }
  };
  return (
    <div className="space-y-4">
      <PageHeader title="Threat intelligence" subtitle="CISA KEV · FIRST EPSS · Exploit-DB · NVD · MITRE CWE/CAPEC/ATT&CK"
        actions={can("intel:sync") && <button className="btn" onClick={async () => { await api("/intel/sync", { method: "POST" }); setMsg("Feed synchronisation started in the background."); }}>Sync feeds now</button>} />
      {msg && <p className="text-sm text-emerald-800" role="status">{msg}</p>}
      <Section title="Feed health">
        {feeds.loading && !feeds.data ? <Loading /> : <ErrorBox error={feeds.error} />}
        {feeds.data && <table className="w-full"><thead><tr>{["Feed", "Records", "Version", "Last success", "State"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{feeds.data.map((f) => <tr key={f.feed}><td className="td font-medium">{f.feed}</td><td className="td num">{f.records}</td><td className="td text-xs">{f.version || "–"}</td>
            <td className="td text-xs">{f.feed === "cves_local" ? "–" : fmtDateTime(f.last_success)}</td>
            <td className="td text-xs">{f.feed === "cves_local" ? "" : f.last_error ? <span className="text-red-800">✕ {f.last_error.slice(0, 80)}</span> : f.stale ? <span className="text-red-800">⚠ stale</span> : "✓ current"}</td></tr>)}</tbody></table>}
      </Section>
      <Section title="CVE lookup">
        <form onSubmit={lookup} className="flex gap-2"><input className="input max-w-xs" value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE-2021-44228" aria-label="CVE id" /><button className="btn-primary">Look up</button></form>
        <div className="mt-3"><ErrorBox error={err} /></div>
        {cve && <div className="mt-3 grid gap-4 lg:grid-cols-2">
          <div><KV items={[["CVE", cve.cve_id], ["Published", fmtDateTime(cve.published)], ["CVSS", cve.cvss_score ? `${cve.cvss_score} ${cve.cvss_vector || ""}` : "–"],
            ["CWE", (cve.cwe_ids || []).join(", ") || "–"], ["KEV", cve.kev ? `⚠ listed ${cve.kev.date_added}${cve.kev.ransomware_use ? " · ransomware" : ""}` : "not listed"],
            ["EPSS", cve.epss.length ? `${cve.epss[0].epss.toFixed(4)} (${cve.epss[0].date})` : "–"], ["Open findings in your organisation", cve.open_findings_in_org],
            ["Source", cve.source === "stub" ? "not in NVD yet (stub)" : "NVD"]]} />
            <p className="mt-2 text-sm text-ink-muted">{cve.description}</p></div>
          {cve.prediction && <div><KV items={[["P (deployed)", fmtPct(cve.prediction.p_final, 3)], ["Model", cve.prediction.model_version], ["Source", cve.prediction.source]]} />
            {cve.prediction.top_factors?.length > 0 && <div className="mt-2"><ShapBars factors={cve.prediction.top_factors} /></div>}</div>}
        </div>}
      </Section>
      <Section title="EPSS movers in your environment">
        {movers.data && (movers.data.items.length ? <table className="w-full"><thead><tr><th className="th">CVE</th><th className="th">EPSS</th><th className="th">Previous</th><th className="th">Change</th></tr></thead>
          <tbody>{movers.data.items.map((m) => <tr key={m.cve_id}><td className="td">{m.cve_id}</td><td className="td num">{m.epss.toFixed(4)}</td><td className="td num">{m.previous?.toFixed(4) ?? "–"}</td><td className="td num">{m.delta > 0 ? "▲ +" : "▼ "}{m.delta.toFixed(4)}</td></tr>)}</tbody></table>
          : <p className="text-sm text-ink-muted">Needs two EPSS score dates in the database (dates loaded: {movers.data.dates.join(", ") || "none"}).</p>)}
      </Section>
    </div>
  );
}
