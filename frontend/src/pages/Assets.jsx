import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import Icon from "../components/icons";
import { Callout, Empty, ErrorBox, Loading, Modal, PageHeader, Pagination, Pill, Status } from "../components/ui";
import { api, qs } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { BANDS, bandFor, fmtDate, fmtNum, titleCase } from "../lib/format";
import { useToast } from "../lib/toast";

export function AssetForm({ initial = {}, onSubmit, onCancel, create }) {
  const [a, setA] = useState({ name: "", asset_type: "host", ip_address: "", hostname: "", environment: "production",
    criticality: 3, exposure: "internal", owner_team: "", business_unit: "", data_classification: "", ...initial });
  const [error, setError] = useState(null);
  const ch = (k) => (e) => setA({ ...a, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault(); setError(null);
    const body = { ...a, criticality: Number(a.criticality) };
    Object.keys(body).forEach((k) => body[k] === "" && delete body[k]);
    try { await onSubmit(body); } catch (err) { setError(err.message); }
  };
  return (
    <form onSubmit={submit} className="grid grid-cols-2 gap-3">
      {create && <>
        <div className="col-span-2"><label className="label">Name</label><input className="input" value={a.name} onChange={ch("name")} required /></div>
        <div><label className="label">Type</label><select className="input" value={a.asset_type} onChange={ch("asset_type")}>
          {["host", "container_image", "web_app", "repository", "application", "cloud_resource"].map((t) => <option key={t}>{t}</option>)}</select></div>
        <div><label className="label">IP address</label><input className="input" value={a.ip_address || ""} onChange={ch("ip_address")} /></div>
      </>}
      <div><label className="label">Criticality (1 low – 5 crown jewel)</label><select className="input" value={a.criticality} onChange={ch("criticality")}>
        {[1, 2, 3, 4, 5].map((n) => <option key={n}>{n}</option>)}</select></div>
      <div><label className="label">Exposure</label><select className="input" value={a.exposure} onChange={ch("exposure")}>
        {["internet", "dmz", "internal", "isolated"].map((t) => <option key={t}>{t}</option>)}</select></div>
      <div><label className="label">Environment</label><select className="input" value={a.environment} onChange={ch("environment")}>
        {["production", "staging", "development", "lab"].map((t) => <option key={t}>{t}</option>)}</select></div>
      <div><label className="label">Owner team</label><input className="input" value={a.owner_team || ""} onChange={ch("owner_team")} /></div>
      <div><label className="label">Business unit</label><input className="input" value={a.business_unit || ""} onChange={ch("business_unit")} /></div>
      <div><label className="label">Data classification</label><input className="input" value={a.data_classification || ""} onChange={ch("data_classification")} placeholder="e.g. PII, internal" /></div>
      {error && <div className="col-span-2"><Callout tone="danger" icon="alertCircle">{error}</Callout></div>}
      <div className="col-span-2 flex justify-end gap-2 pt-1"><button type="button" className="btn" onClick={onCancel}>Cancel</button><button className="btn-primary">Save</button></div>
    </form>
  );
}

const TYPE_ICON = { host: "server", container_image: "package", web_app: "globe", repository: "file", application: "layers", cloud_resource: "network" };
const EXPOSURE_TONE = { internet: "danger", dmz: "warn", internal: "info", isolated: "neutral" };

function MiniBands({ counts }) {
  const total = BANDS.reduce((s, b) => s + (counts?.[b] || 0), 0);
  if (!total) return <span className="text-xs text-ink-faint">none</span>;
  return (
    <div className="w-32" title={BANDS.map((b) => `${b}: ${counts[b] || 0}`).join(", ")}>
      <div className="flex h-1.5 overflow-hidden rounded-full bg-surface-3">
        {BANDS.filter((b) => counts[b]).map((b) => <div key={b} style={{ width: `${(100 * counts[b]) / total}%`, background: `rgb(var(--sev-${b.toLowerCase()}))` }} />)}
      </div>
      <div className="mt-1 flex gap-2 text-[11px] num text-ink-muted">{BANDS.filter((b) => counts[b]).map((b) => <span key={b}>{b[0]} {counts[b]}</span>)}<span className="ml-auto font-semibold text-ink">{total}</span></div>
    </div>
  );
}

export default function Assets() {
  const { can } = useAuth();
  const toast = useToast();
  const [sp] = useSearchParams();
  const [page, setPage] = useState(1);
  const init = { search: sp.get("search") || "", exposure: sp.get("exposure") || "", status: sp.get("status") || "" };
  const [filters, setFilters] = useState(init);
  const [applied, setApplied] = useState(init);
  const [creating, setCreating] = useState(false);
  const { data, error, loading, reload } = useApi(`/assets${qs({ page, size: 50, ...applied })}`);
  const apply = (f) => { setPage(1); setFilters(f); setApplied(f); };
  return (
    <div>
      <PageHeader title="Asset management" eyebrow="Vulnerability management" icon="server" subtitle="Inventory with business context – criticality and exposure drive every risk score."
        actions={can("assets:write") && <button className="btn-primary" onClick={() => setCreating(true)}><Icon name="plus" size={15} />Add asset</button>} />
      <form className="card mb-4 flex flex-wrap items-center gap-2 p-4" onSubmit={(e) => { e.preventDefault(); apply(filters); }}>
        <div className="relative min-w-[220px] flex-1"><Icon name="search" size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
          <input className="input pl-9" value={filters.search} onChange={(e) => setFilters({ ...filters, search: e.target.value })} placeholder="Search name, identifier or IP" aria-label="Search assets" /></div>
        <select className="input w-auto" aria-label="Exposure" value={filters.exposure} onChange={(e) => apply({ ...filters, exposure: e.target.value })}>
          <option value="">All exposures</option>{["internet", "dmz", "internal", "isolated"].map((x) => <option key={x} value={x}>{titleCase(x)}</option>)}</select>
        <select className="input w-auto" aria-label="Status" value={filters.status} onChange={(e) => apply({ ...filters, status: e.target.value })}>
          <option value="">All statuses</option>{["active", "unclassified", "quarantined", "decommissioned"].map((x) => <option key={x} value={x}>{titleCase(x)}</option>)}</select>
        <button className="btn">Apply</button>
      </form>
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <div className="card"><Loading rows={6} /></div> : data && (
        <div className="card overflow-hidden p-0">
          {data.items.length ? <div className="table-wrap"><table>
            <thead><tr><th className="th">Asset</th><th className="th">Risk</th><th className="th">Open findings</th><th className="th">Criticality</th><th className="th">Exposure</th><th className="th">Owner</th><th className="th">Status</th><th className="th">Last seen</th></tr></thead>
            <tbody>{data.items.map((a) => (
              <tr key={a.id} className="row">
                <td className="td"><div className="flex items-center gap-3"><span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-surface-3 text-ink-muted"><Icon name={TYPE_ICON[a.asset_type] || "server"} size={17} /></span>
                  <div className="min-w-0"><Link to={`/assets/${a.id}`} className="link">{a.name}</Link><div className="truncate text-xs text-ink-faint">{a.identifier} · {a.asset_type}</div></div></div></td>
                <td className="td"><div className="flex items-center gap-2"><span className="sev num" data-band={bandFor(a.risk_score)}>{fmtNum(a.risk_score)}</span></div></td>
                <td className="td"><MiniBands counts={a.finding_counts} /></td>
                <td className="td"><div className="flex gap-0.5" title={`Criticality ${a.criticality}/5`}>{[1, 2, 3, 4, 5].map((n) => <span key={n} className={`h-3 w-1.5 rounded-sm ${n <= a.criticality ? "bg-accent" : "bg-surface-3"}`} />)}</div></td>
                <td className="td"><Pill tone={EXPOSURE_TONE[a.exposure] || "neutral"}>{titleCase(a.exposure)}</Pill></td>
                <td className="td text-xs">{a.owner_team || "–"}</td><td className="td"><Status value={a.status} /></td>
                <td className="td num text-xs text-ink-muted">{fmtDate(a.last_seen)}</td>
              </tr>))}</tbody>
          </table></div> : <div className="p-6"><Empty icon="server" title="No assets match">Assets are created automatically by scan imports, or add one manually.</Empty></div>}
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </div>
      )}
      {creating && <Modal title="Add asset" onClose={() => setCreating(false)}>
        <AssetForm create onCancel={() => setCreating(false)} onSubmit={async (body) => { await api("/assets", { method: "POST", body }); toast.success(`Asset ${body.name} created.`); setCreating(false); reload(); }} />
      </Modal>}
    </div>
  );
}
