import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import Icon from "../components/icons";
import { BandBadge, Drawer, Empty, ErrorBox, KV, Loading, PageHeader, Pagination, Status } from "../components/ui";
import { download, qs } from "../lib/api";
import { useApi } from "../lib/hooks";
import { BANDS, daysUntil, fmtDate, fmtDateTime, fmtProb, titleCase } from "../lib/format";

const CVSS_PRESETS = [
  ["", "Any CVSS", null, null], ["critical", "Critical · 9.0–10", 9, 10], ["high", "High · 7.0–8.9", 7, 8.9],
  ["medium", "Medium · 4.0–6.9", 4, 6.9], ["low", "Low · 0.1–3.9", 0.1, 3.9],
];
const STATUSES = [["open", "Open"], ["all", "All statuses"], ["fixed", "Fixed (verified)"], ["accepted_risk", "Accepted risk"], ["false_positive", "False positive"]];
const SCANNERS = ["trivy", "nmap", "zap", "openvas", "nessus", "csv"];

function cvssTone(v) { return v >= 9 ? "Critical" : v >= 7 ? "High" : v >= 4 ? "Medium" : "Low"; }
function CvssChip({ value }) {
  if (value === null || value === undefined) return <span className="text-xs text-ink-faint">–</span>;
  return <span className="sev num" data-band={cvssTone(value)} title={`CVSS ${value}`}>{Number(value).toFixed(1)}</span>;
}

function SortHead({ k, label, sort, onSort, className = "" }) {
  const on = sort === k || sort === `-${k}`;
  return (
    <th className={`th ${className}`} aria-sort={on ? (sort.startsWith("-") ? "descending" : "ascending") : "none"}>
      <button className={`inline-flex items-center gap-1 uppercase tracking-wider hover:text-ink ${on ? "text-ink" : ""}`} onClick={() => onSort(k)}>
        {label}<Icon name={on ? (sort.startsWith("-") ? "sortDown" : "sortUp") : "sort"} size={13} className={on ? "" : "opacity-50"} />
      </button>
    </th>
  );
}

function FindingPanel({ id, onClose }) {
  const { data: f, error, loading } = useApi(`/findings/${id}`);
  const ti = f?.threat_intel, pred = f?.prediction, rem = f?.remediations?.[0];
  const due = f && daysUntil(f.due_date);
  return (
    <Drawer title={f ? (f.cve_id || f.title) : "Loading…"} subtitle={f ? `${f.asset.name}${f.package_name ? ` · ${f.package_name} ${f.installed_version || ""}` : ""}` : ""} onClose={onClose}
      footer={<div className="flex justify-between gap-2"><button className="btn" onClick={onClose}>Close</button>
        <Link to={`/findings/${id}`} className="btn-primary">Open full details<Icon name="arrowRight" size={15} /></Link></div>}>
      <ErrorBox error={error} />
      {loading && !f ? <Loading rows={6} /> : f && (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center gap-3">
            <div className="text-4xl font-semibold tracking-tight">{Number(f.risk_score).toFixed(1)}</div>
            <div className="space-y-1"><BandBadge band={f.risk_band} /><div><Status value={f.status} /></div></div>
            <div className="ml-auto text-right text-xs text-ink-faint">risk score<br />0–100</div>
          </div>
          <div className="grid grid-cols-3 gap-2 text-center">
            <div className="rounded-lg border border-line bg-surface-2 p-2.5"><div className="eyebrow">CVSS</div><div className="mt-1 text-lg font-semibold">{f.cve?.cvss_score ?? f.scanner_score ?? "–"}</div></div>
            <div className="rounded-lg border border-line bg-surface-2 p-2.5"><div className="eyebrow">EPSS</div><div className="mt-1 text-lg font-semibold">{ti?.epss?.[0] ? fmtProb(ti.epss[0].epss) : "–"}</div></div>
            <div className="rounded-lg border border-line bg-surface-2 p-2.5"><div className="eyebrow">P (ML)</div><div className="mt-1 text-lg font-semibold">{f.risk ? fmtProb(f.risk.p) : "–"}</div></div>
          </div>
          {ti?.kev && <div className="callout tone-danger"><Icon name="flame" size={18} /><div><b>Known exploited</b> – in CISA KEV since {ti.kev.date_added}{ti.kev.ransomware_use ? " · used in ransomware" : ""}</div></div>}
          <KV items={[
            ["Asset", <Link className="link" to={`/assets/${f.asset.id}`}>{f.asset.name}</Link>],
            ["Context", `criticality ${f.asset.criticality}/5 · ${f.asset.exposure} · ${f.asset.environment}`],
            f.package_name && ["Component", `${f.package_name} ${f.installed_version || ""}${f.fixed_version_scanner ? ` → ${f.fixed_version_scanner}` : ""}`],
            f.port && ["Port", `${f.port}/${f.protocol}`],
            ["Scanner", `${f.scanner}${f.scanner_severity ? ` · ${f.scanner_severity}` : ""}`],
            ["SLA due", f.due_date ? `${fmtDate(f.due_date)}${due !== null ? (due < 0 ? ` (${-due} d overdue)` : ` (${due} d left)`) : ""}` : "–"],
            ["First seen", fmtDateTime(f.first_seen)],
            pred && ["Model", pred.model_version],
          ]} />
          {(f.cve?.description || f.description) && <div><div className="eyebrow mb-1.5">Description</div><p className="text-sm leading-relaxed text-ink-muted">{(f.cve?.description || f.description).slice(0, 600)}{(f.cve?.description || f.description).length > 600 ? "…" : ""}</p></div>}
          {rem && <div><div className="eyebrow mb-1.5">Recommended remediation</div>
            <div className="rounded-lg border border-line p-3">
              <div className="flex items-start justify-between gap-2"><Link to={`/remediations/${rem.id}`} className="link">{rem.title}</Link><Status value={rem.status} /></div>
              <div className="mt-1 text-xs text-ink-faint">{titleCase(rem.action_type)} · confidence {rem.confidence}</div>
              {rem.command && <pre className="code mt-2">{rem.command}</pre>}
            </div></div>}
        </div>
      )}
    </Drawer>
  );
}

export default function Findings() {
  const [sp, setSp] = useSearchParams();
  const f = Object.fromEntries(sp.entries());
  const [search, setSearch] = useState(f.search || "");
  useEffect(() => setSearch(f.search || ""), [f.search]);
  const [selected, setSelected] = useState(null);
  const size = Number(f.size) || 25;
  const params = { page: f.page || 1, size, status: f.status || "open", band: f.band, scanner: f.scanner, kev: f.kev, overdue: f.overdue,
    search: f.search, asset_id: f.asset_id, cvss_min: f.cvss_min, cvss_max: f.cvss_max, sort: f.sort || "-risk_score" };
  const { data, error, loading, reload } = useApi(`/findings${qs(params)}`);
  const set = (k, v) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); if (k !== "page") n.delete("page"); setSp(n); };
  const setMany = (obj) => { const n = new URLSearchParams(sp); Object.entries(obj).forEach(([k, v]) => (v || v === 0 ? n.set(k, v) : n.delete(k))); n.delete("page"); setSp(n); };
  const sortBy = (k) => set("sort", params.sort === `-${k}` ? k : `-${k}`);
  const bands = (params.band || "").split(",").filter(Boolean);
  const toggleBand = (b) => set("band", (bands.includes(b) ? bands.filter((x) => x !== b) : [...bands, b]).join(","));
  const preset = CVSS_PRESETS.find((p) => String(p[2] ?? "") === String(params.cvss_min ?? "") && String(p[3] ?? "") === String(params.cvss_max ?? ""));
  const chips = [
    params.search && ["search", `“${params.search}”`], bands.length && ["band", `Severity: ${bands.join(", ")}`],
    params.status !== "open" && ["status", `Status: ${STATUSES.find((s) => s[0] === params.status)?.[1] || params.status}`],
    params.scanner && ["scanner", `Scanner: ${params.scanner}`], (params.cvss_min || params.cvss_max) && ["cvss", `CVSS ${params.cvss_min ?? 0}–${params.cvss_max ?? 10}`],
    params.kev === "true" && ["kev", "Known exploited"], params.overdue === "true" && ["overdue", "Overdue"], params.asset_id && ["asset_id", `Asset #${params.asset_id}`],
  ].filter(Boolean);
  const clear = (k) => (k === "cvss" ? setMany({ cvss_min: "", cvss_max: "" }) : set(k, ""));

  return (
    <div>
      <PageHeader title="Vulnerabilities" eyebrow="Vulnerability management" subtitle="Every finding across your assets, ranked by contextual risk. Select a row for a quick look."
        actions={<button className="btn" onClick={() => download(`/findings/export.csv${qs({ status: params.status, band: params.band, asset_id: params.asset_id })}`, "ivmp_findings.csv")}><Icon name="download" size={15} />Export CSV</button>} />

      <div className="card mb-4 space-y-3 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <form className="relative min-w-[240px] flex-1" onSubmit={(e) => { e.preventDefault(); set("search", search.trim()); }} role="search">
            <Icon name="search" size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
            <input id="q" className="input pl-9 pr-20" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search CVE, title, package or asset — e.g. CVE-2021-44228 or log4j"
              aria-label="Search (CVE, title, package, asset)" />
            <button className="btn-primary btn-sm absolute right-1 top-1/2 -translate-y-1/2">Search</button>
          </form>
          <select className="input w-auto" aria-label="Status" value={params.status} onChange={(e) => set("status", e.target.value)}>
            {STATUSES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
          <select className="input w-auto" aria-label="CVSS range" value={preset ? preset[0] : "custom"} onChange={(e) => { const p = CVSS_PRESETS.find((x) => x[0] === e.target.value); setMany({ cvss_min: p[2] ?? "", cvss_max: p[3] ?? "" }); }}>
            {CVSS_PRESETS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}{!preset && <option value="custom">CVSS {params.cvss_min}–{params.cvss_max}</option>}</select>
          <select className="input w-auto" aria-label="Scanner" value={params.scanner || ""} onChange={(e) => set("scanner", e.target.value)}>
            <option value="">All scanners</option>{SCANNERS.map((s) => <option key={s} value={s}>{s}</option>)}</select>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span className="eyebrow mr-1">Severity</span>
          {BANDS.map((b) => {
            const on = bands.includes(b);
            return (
              <button key={b} type="button" onClick={() => toggleBand(b)} aria-pressed={on}
                className={`sev cursor-pointer transition ${on ? "ring-2 ring-[rgb(var(--c)/.45)]" : "opacity-70 hover:opacity-100"}`} data-band={b}>{b}</button>
            );
          })}
          <span className="mx-1 h-5 w-px bg-line" />
          <label className={`pill cursor-pointer ${params.kev === "true" ? "tone-danger" : "tone-neutral"}`}>
            <input type="checkbox" className="sr-only" checked={params.kev === "true"} onChange={(e) => set("kev", e.target.checked ? "true" : "")} /><Icon name="flame" size={12} />KEV only</label>
          <label className={`pill cursor-pointer ${params.overdue === "true" ? "tone-warn" : "tone-neutral"}`}>
            <input type="checkbox" className="sr-only" checked={params.overdue === "true"} onChange={(e) => set("overdue", e.target.checked ? "true" : "")} /><Icon name="clock" size={12} />Overdue</label>
          <div className="ml-auto flex items-center gap-2 text-xs text-ink-faint">
            <span>Rows</span>
            <select className="input w-auto py-1 text-xs" aria-label="Rows per page" value={size} onChange={(e) => set("size", e.target.value)}>{[25, 50, 100].map((n) => <option key={n}>{n}</option>)}</select>
          </div>
        </div>
        {chips.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 border-t border-line pt-3">
            <Icon name="filter" size={14} className="text-ink-faint" />
            {chips.map(([k, label]) => (
              <button key={k} className="chip hover:border-line-strong hover:text-ink" onClick={() => clear(k)} aria-label={`Remove filter ${label}`}>{label}<Icon name="x" size={12} /></button>
            ))}
            <button className="ml-1 text-xs font-medium text-accent-ink hover:underline" onClick={() => setSp(new URLSearchParams())}>Clear all</button>
          </div>
        )}
      </div>

      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <div className="card"><Loading rows={8} /></div> : data && (
        <div className={`card overflow-hidden p-0 transition-opacity ${loading ? "opacity-60" : ""}`}>
          {data.items.length ? (
            <div className="table-wrap">
              <table>
                <thead><tr>
                  <SortHead k="risk_score" label="Risk" sort={params.sort} onSort={sortBy} />
                  <SortHead k="cve_id" label="Vulnerability" sort={params.sort} onSort={sortBy} />
                  <th className="th">CVSS</th>
                  <SortHead k="asset" label="Asset" sort={params.sort} onSort={sortBy} />
                  <th className="th">Component</th><th className="th">Status</th>
                  <SortHead k="due_date" label="Due" sort={params.sort} onSort={sortBy} />
                  <SortHead k="first_seen" label="First seen" sort={params.sort} onSort={sortBy} className="hidden 2xl:table-cell" />
                </tr></thead>
                <tbody>
                  {data.items.map((x) => {
                    const d = daysUntil(x.due_date);
                    const openish = ["new", "open", "in_progress", "reopened"].includes(x.status);
                    return (
                      <tr key={x.id} className={`row cursor-pointer ${selected === x.id ? "bg-accent/5" : ""}`} onClick={() => setSelected(x.id)}>
                        <td className="td"><BandBadge band={x.risk_band} score={x.risk_score} /></td>
                        <td className="td">
                          <Link className="link whitespace-nowrap" to={`/findings/${x.id}`} onClick={(e) => e.stopPropagation()}>{x.cve_id || x.title}</Link>
                          {x.cve_id && <div className="max-w-[17rem] truncate text-xs text-ink-faint 2xl:max-w-md" title={x.title}>{x.title}</div>}
                        </td>
                        <td className="td"><CvssChip value={x.cvss} /></td>
                        <td className="td text-ink-muted">{x.asset_name}</td>
                        <td className="td text-xs">{x.package_name ? <><div className="max-w-[11rem] truncate font-medium text-ink" title={x.package_name}>{x.package_name}</div><div className="whitespace-nowrap text-ink-faint">{x.installed_version}{x.fixed_version_scanner ? ` → ${x.fixed_version_scanner}` : ""}</div></> : x.port ? `${x.port}/${x.protocol}` : "–"}
                          <div className="mt-0.5 text-[11px] text-ink-faint">via {x.scanner}</div></td>
                        <td className="td"><Status value={x.status} /></td>
                        <td className="td whitespace-nowrap text-xs">{openish && d !== null && d < 0 ? <span className="pill tone-danger num">{-d} d overdue</span> : <span className="num text-ink-muted">{fmtDate(x.due_date)}</span>}</td>
                        <td className="td hidden whitespace-nowrap text-xs text-ink-muted num 2xl:table-cell">{fmtDate(x.first_seen)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : <div className="p-6"><Empty icon="search" title="No findings match these filters" action={chips.length ? <button className="btn" onClick={() => setSp(new URLSearchParams())}>Clear filters</button> : null}>Try widening the status or severity filters.</Empty></div>}
          <Pagination page={data.page} size={data.size} total={data.total} onPage={(p) => set("page", String(p))} />
        </div>
      )}
      {selected && <FindingPanel id={selected} onClose={() => setSelected(null)} />}
    </div>
  );
}
