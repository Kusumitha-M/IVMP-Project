import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import Icon from "../components/icons";
import { Empty, ErrorBox, IconTile, Loading, PageHeader, Pill, Section } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtAgo, fmtDateTime } from "../lib/format";
import { useToast } from "../lib/toast";

const FEED_META = {
  kev: ["CISA KEV", "Known exploited vulnerabilities catalogue", "flame"], epss: ["FIRST EPSS", "Daily exploit-prediction scores", "activity"],
  exploitdb: ["Exploit-DB", "Public exploit references", "bug"], cwe: ["MITRE CWE", "Weakness taxonomy", "layers"],
  capec: ["MITRE CAPEC", "Attack patterns → ATT&CK", "network"], nvd: ["NVD", "CVE descriptions and CVSS", "database"], cves_local: ["Local CVE store", "CVE records in the database", "database"],
};

export default function Intel() {
  const { can } = useAuth();
  const toast = useToast();
  const nav = useNavigate();
  const feeds = useApi("/intel/feeds");
  const movers = useApi("/intel/epss-movers");
  const [q, setQ] = useState("");
  const sync = async () => {
    try { await api("/intel/sync", { method: "POST" }); toast.success("Feed synchronisation started in the background."); } catch (e) { toast.error(e); }
  };
  return (
    <div className="space-y-4">
      <PageHeader title="Threat intelligence" eyebrow="Threat intelligence" icon="globe" subtitle="CISA KEV · FIRST EPSS · Exploit-DB · NVD · MITRE CWE / CAPEC / ATT&CK – synchronised nightly"
        actions={can("intel:sync") && <button className="btn-primary" onClick={sync}><Icon name="refresh" size={15} />Sync feeds now</button>} />

      <form className="card flex flex-wrap items-center gap-3 p-4" onSubmit={(e) => { e.preventDefault(); if (q.trim()) nav(`/cves?id=${encodeURIComponent(q.trim().toUpperCase())}`); }}>
        <IconTile icon="search" size="sm" />
        <div className="min-w-[200px] flex-1"><div className="text-sm font-medium">CVE lookup</div><div className="text-xs text-ink-faint">Opens the CVE Explorer with NVD, KEV, EPSS and the ML explanation.</div></div>
        <input className="input w-60 font-mono" value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE-2021-44228" aria-label="CVE id" />
        <button className="btn">Look up<Icon name="arrowRight" size={15} /></button>
      </form>

      <Section title="Feed health" icon="database" subtitle="Freshness of every intelligence source the risk score depends on">
        {feeds.loading && !feeds.data ? <Loading /> : <ErrorBox error={feeds.error} />}
        {feeds.data && <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {feeds.data.map((f) => {
            const local = f.feed === "cves_local";
            const [name, desc, icon] = FEED_META[f.feed] || [f.feed, "", "database"];
            const state = local ? ["accent", "Stored", "database"] : f.last_error ? ["danger", "Error", "alertCircle"] : f.stale ? ["warn", "Stale", "alert"] : ["success", "Current", "checkCircle"];
            return (
              <div key={f.feed} className="rounded-xl border border-line bg-surface-2 p-4">
                <div className="flex items-start justify-between gap-2"><IconTile icon={icon} tone={state[0]} size="sm" /><Pill tone={state[0]} icon={state[2]}>{state[1]}</Pill></div>
                <div className="mt-3 text-sm font-semibold">{name}</div><div className="text-xs text-ink-faint">{desc}</div>
                <div className="mt-3 flex items-end justify-between gap-2 border-t border-line pt-2.5">
                  <div><div className="text-lg font-semibold num">{f.records?.toLocaleString() ?? "–"}</div><div className="text-[11px] text-ink-faint">records{f.version ? ` · ${f.version}` : ""}</div></div>
                  <div className="text-right text-[11px] text-ink-faint" title={fmtDateTime(f.last_success)}>{local ? "" : f.last_success ? `synced ${fmtAgo(f.last_success)}` : "never synced"}</div>
                </div>
                {f.last_error && <p className="mt-2 line-clamp-2 text-[11px] text-danger-ink" title={f.last_error}>{f.last_error}</p>}
              </div>
            );
          })}
        </div>}
      </Section>

      <Section flush title="EPSS movers in your environment" icon="trendUp" subtitle={movers.data?.dates?.length === 2 ? `Change between ${movers.data.dates[1]} and ${movers.data.dates[0]}` : "Largest day-over-day EPSS changes for CVEs in open findings"}>
        {movers.data && (movers.data.items.length ? <div className="table-wrap"><table><thead><tr><th className="th">CVE</th><th className="th">EPSS</th><th className="th">Previous</th><th className="th">Change</th></tr></thead>
          <tbody>{movers.data.items.map((m) => <tr key={m.cve_id} className="row"><td className="td"><Link className="link font-mono text-[13px]" to={`/cves?id=${m.cve_id}`}>{m.cve_id}</Link></td><td className="td num">{m.epss.toFixed(4)}</td><td className="td num text-ink-muted">{m.previous?.toFixed(4) ?? "–"}</td>
            <td className="td"><Pill tone={m.delta > 0 ? "danger" : "success"} icon={m.delta > 0 ? "trendUp" : "trendDown"}>{m.delta > 0 ? "+" : ""}{m.delta.toFixed(4)}</Pill></td></tr>)}</tbody></table></div>
          : <div className="p-5"><Empty compact icon="activity" title="No movers yet">Needs two EPSS score dates in the database (dates loaded: {movers.data.dates.join(", ") || "none"}).</Empty></div>)}
      </Section>
    </div>
  );
}
