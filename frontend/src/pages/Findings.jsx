import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { BandBadge, ErrorBox, Loading, PageHeader, Pagination, Status } from "../components/ui";
import { download, qs } from "../lib/api";
import { useApi } from "../lib/hooks";
import { fmtDate } from "../lib/format";

export default function Findings() {
  const [sp, setSp] = useSearchParams();
  const f = Object.fromEntries(sp.entries());
  const [search, setSearch] = useState(f.search || "");
  const params = { page: f.page || 1, size: 50, status: f.status || "open", band: f.band, scanner: f.scanner, kev: f.kev,
    overdue: f.overdue, search: f.search, asset_id: f.asset_id, sort: f.sort || "-risk_score" };
  const { data, error, loading, reload } = useApi(`/findings${qs(params)}`);
  const set = (k, v) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); if (k !== "page") n.delete("page"); setSp(n); };
  const sortBy = (k) => set("sort", params.sort === `-${k}` ? k : `-${k}`);
  return (
    <div>
      <PageHeader title="Vulnerabilities" subtitle="All findings across assets, risk-ranked"
        actions={<button className="btn" onClick={() => download(`/findings/export.csv${qs({ status: params.status, band: params.band })}`, "ivmp_findings.csv")}>Export CSV</button>} />
      <form className="card mb-3 flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); set("search", search); }}>
        <div className="min-w-[220px] flex-1"><label className="label" htmlFor="q">Search (CVE, title, package, asset)</label>
          <input id="q" className="input" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="e.g. CVE-2021-44228 or log4j" /></div>
        <div><label className="label" htmlFor="st">Status</label>
          <select id="st" className="input" value={params.status} onChange={(e) => set("status", e.target.value)}>
            <option value="open">Open</option><option value="all">All</option><option value="fixed">Fixed</option>
            <option value="accepted_risk">Accepted risk</option><option value="false_positive">False positive</option></select></div>
        <div><label className="label" htmlFor="bd">Band</label>
          <select id="bd" className="input" value={params.band || ""} onChange={(e) => set("band", e.target.value)}>
            <option value="">All</option>{["Critical", "High", "Medium", "Low"].map((b) => <option key={b}>{b}</option>)}</select></div>
        <div><label className="label" htmlFor="sc">Scanner</label>
          <select id="sc" className="input" value={params.scanner || ""} onChange={(e) => set("scanner", e.target.value)}>
            <option value="">All</option>{["trivy", "nmap", "zap", "openvas", "nessus", "csv"].map((s) => <option key={s}>{s}</option>)}</select></div>
        <label className="flex items-center gap-1.5 text-sm"><input type="checkbox" checked={params.kev === "true"} onChange={(e) => set("kev", e.target.checked ? "true" : "")} /> KEV only</label>
        <label className="flex items-center gap-1.5 text-sm"><input type="checkbox" checked={params.overdue === "true"} onChange={(e) => set("overdue", e.target.checked ? "true" : "")} /> Overdue</label>
        <button className="btn">Apply</button>
      </form>
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : data && (
        <div className="card p-0 overflow-x-auto">
          <table className="w-full">
            <thead><tr>
              <th className="th cursor-pointer" onClick={() => sortBy("risk_score")}>Risk ↕</th>
              <th className="th cursor-pointer" onClick={() => sortBy("cve_id")}>Vulnerability ↕</th>
              <th className="th cursor-pointer" onClick={() => sortBy("asset")}>Asset ↕</th>
              <th className="th">Component</th><th className="th">Scanner</th><th className="th">Status</th>
              <th className="th cursor-pointer" onClick={() => sortBy("due_date")}>Due ↕</th>
              <th className="th cursor-pointer" onClick={() => sortBy("first_seen")}>First seen ↕</th></tr></thead>
            <tbody>
              {data.items.map((x) => (
                <tr key={x.id} className="hover:bg-slate-50">
                  <td className="td"><BandBadge band={x.risk_band} score={x.risk_score} /></td>
                  <td className="td max-w-md"><Link className="font-medium hover:underline" to={`/findings/${x.id}`}>{x.cve_id || x.title}</Link>
                    {x.cve_id && <div className="truncate text-xs text-ink-muted">{x.title}</div>}</td>
                  <td className="td">{x.asset_name}</td>
                  <td className="td text-xs">{x.package_name ? <>{x.package_name}<br /><span className="text-ink-muted">{x.installed_version}{x.fixed_version_scanner ? ` → ${x.fixed_version_scanner}` : ""}</span></> : x.port ? `${x.port}/${x.protocol}` : "–"}</td>
                  <td className="td text-xs">{x.scanner}</td>
                  <td className="td"><Status value={x.status} /></td>
                  <td className="td num whitespace-nowrap text-xs">{fmtDate(x.due_date)}</td>
                  <td className="td num whitespace-nowrap text-xs">{fmtDate(x.first_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <Pagination page={data.page} size={data.size} total={data.total} onPage={(p) => set("page", String(p))} />
        </div>
      )}
    </div>
  );
}
