import { useState } from "react";
import { Link } from "react-router-dom";
import { ErrorBox, Loading, Modal, PageHeader, Pagination, Status } from "../components/ui";
import { api, qs } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { BAND_COLOR, BANDS, fmtDate, fmtNum } from "../lib/format";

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
      {error && <div className="col-span-2 text-sm text-red-800" role="alert">{error}</div>}
      <div className="col-span-2 flex justify-end gap-2"><button type="button" className="btn" onClick={onCancel}>Cancel</button><button className="btn-primary">Save</button></div>
    </form>
  );
}

function MiniBands({ counts }) {
  const total = BANDS.reduce((s, b) => s + (counts?.[b] || 0), 0);
  if (!total) return <span className="text-xs text-ink-muted">none</span>;
  return (
    <span className="flex items-center gap-2 text-xs num" title={BANDS.map((b) => `${b}: ${counts[b]}`).join(", ")}>
      {BANDS.filter((b) => counts[b]).map((b) => <span key={b} className="inline-flex items-center gap-1"><span className="inline-block h-2 w-2 rounded-sm" style={{ background: BAND_COLOR[b] }} />{b[0]} {counts[b]}</span>)}
    </span>
  );
}

export default function Assets() {
  const { can } = useAuth();
  const [page, setPage] = useState(1);
  const [filters, setFilters] = useState({ search: "", exposure: "", status: "" });
  const [applied, setApplied] = useState(filters);
  const [creating, setCreating] = useState(false);
  const { data, error, loading, reload } = useApi(`/assets${qs({ page, size: 50, ...applied })}`);
  return (
    <div>
      <PageHeader title="Assets" subtitle="Inventory with business context – criticality and exposure drive the risk score"
        actions={can("assets:write") && <button className="btn-primary" onClick={() => setCreating(true)}>Add asset</button>} />
      <form className="card mb-3 flex flex-wrap items-end gap-3" onSubmit={(e) => { e.preventDefault(); setPage(1); setApplied(filters); }}>
        <div className="min-w-[220px] flex-1"><label className="label">Search</label><input className="input" value={filters.search} onChange={(e) => setFilters({ ...filters, search: e.target.value })} placeholder="name, identifier, IP" /></div>
        <div><label className="label">Exposure</label><select className="input" value={filters.exposure} onChange={(e) => setFilters({ ...filters, exposure: e.target.value })}>
          <option value="">All</option>{["internet", "dmz", "internal", "isolated"].map((x) => <option key={x}>{x}</option>)}</select></div>
        <div><label className="label">Status</label><select className="input" value={filters.status} onChange={(e) => setFilters({ ...filters, status: e.target.value })}>
          <option value="">All</option>{["active", "unclassified", "quarantined", "decommissioned"].map((x) => <option key={x}>{x}</option>)}</select></div>
        <button className="btn">Apply</button>
      </form>
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : data && (
        <div className="card overflow-x-auto p-0">
          <table className="w-full">
            <thead><tr><th className="th">Asset</th><th className="th">Type</th><th className="th">Risk</th><th className="th">Open findings</th><th className="th">Criticality</th><th className="th">Exposure</th><th className="th">Owner</th><th className="th">Status</th><th className="th">Last seen</th></tr></thead>
            <tbody>{data.items.map((a) => (
              <tr key={a.id} className="hover:bg-slate-50">
                <td className="td"><Link to={`/assets/${a.id}`} className="font-medium hover:underline">{a.name}</Link><div className="text-xs text-ink-muted">{a.identifier}</div></td>
                <td className="td text-xs">{a.asset_type}</td>
                <td className="td num font-medium">{fmtNum(a.risk_score)}</td>
                <td className="td"><MiniBands counts={a.finding_counts} /></td>
                <td className="td num">{a.criticality}/5</td><td className="td text-xs">{a.exposure}</td>
                <td className="td text-xs">{a.owner_team || "–"}</td><td className="td"><Status value={a.status} /></td>
                <td className="td num text-xs">{fmtDate(a.last_seen)}</td>
              </tr>))}</tbody>
          </table>
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </div>
      )}
      {creating && <Modal title="Add asset" onClose={() => setCreating(false)}>
        <AssetForm create onCancel={() => setCreating(false)} onSubmit={async (body) => { await api("/assets", { method: "POST", body }); setCreating(false); reload(); }} />
      </Modal>}
    </div>
  );
}
