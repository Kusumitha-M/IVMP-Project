import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { SeverityDonut } from "../components/charts";
import Icon from "../components/icons";
import { BandBadge, Callout, Empty, ErrorBox, KV, Modal, PageHeader, PageSkeleton, Pill, Section, Status } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { bandFor, fmtDateTime, fmtNum, titleCase } from "../lib/format";
import { useToast } from "../lib/toast";
import { AssetForm } from "./Assets";

const CONTROLS = ["waf", "segmentation", "edr", "virtual_patch"];

function ControlsEditor({ asset, onDone, onCancel }) {
  const [rows, setRows] = useState(CONTROLS.map((c) => {
    const ex = asset.controls.find((x) => x.control_type === c);
    return { control_type: c, enabled: !!ex, verified: ex?.verified || false, notes: ex?.notes || "" };
  }));
  const [error, setError] = useState(null);
  const save = async () => {
    try {
      await api(`/assets/${asset.id}/controls`, { method: "PUT", body: rows.filter((r) => r.enabled).map(({ enabled, ...r }) => r) });
      onDone();
    } catch (e) { setError(e.message); }
  };
  return (
    <div className="space-y-2">
      <p className="text-xs text-ink-faint">Only <b className="text-ink">verified</b> controls reduce risk (C component). Unverified controls are recorded but ignored.</p>
      {rows.map((r, i) => (
        <div key={r.control_type} className="flex items-center gap-3 text-sm">
          <label className="flex w-36 items-center gap-1.5"><input type="checkbox" checked={r.enabled} onChange={(e) => setRows(rows.map((x, j) => j === i ? { ...x, enabled: e.target.checked } : x))} />{r.control_type}</label>
          <label className="flex items-center gap-1.5 text-xs"><input type="checkbox" disabled={!r.enabled} checked={r.verified} onChange={(e) => setRows(rows.map((x, j) => j === i ? { ...x, verified: e.target.checked } : x))} />verified</label>
          <input className="input" disabled={!r.enabled} placeholder="evidence / notes" value={r.notes} onChange={(e) => setRows(rows.map((x, j) => j === i ? { ...x, notes: e.target.value } : x))} />
        </div>))}
      {error && <Callout tone="danger" icon="alertCircle">{error}</Callout>}
      <div className="flex justify-end gap-2 pt-2"><button className="btn" onClick={onCancel}>Cancel</button><button className="btn-primary" onClick={save}>Save & rescore</button></div>
    </div>
  );
}

export default function AssetDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const { data: a, error, loading, reload } = useApi(`/assets/${id}`);
  const [modal, setModal] = useState(null);
  const toast = useToast();
  if (loading && !a) return <PageSkeleton />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  return (
    <div className="space-y-4">
      <Link to="/assets" className="inline-flex items-center gap-1 text-xs font-medium text-ink-faint hover:text-ink"><Icon name="chevronLeft" size={14} />All assets</Link>
      <PageHeader title={a.name} icon="server" subtitle={a.identifier} actions={can("assets:write") && <>
        <button className="btn" onClick={() => setModal("edit")}><Icon name="sliders" size={15} />Edit context</button>
        <button className="btn" onClick={() => setModal("controls")}><Icon name="shield" size={15} />Controls</button></>} />
      {a.status === "unclassified" && <Callout tone="warn" icon="alert" title="Unclassified asset">Discovered automatically by a scan. Set criticality and exposure so the risk score reflects business context (defaults: criticality 3, internal).</Callout>}
      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Context" icon="info">
          <div className="mb-4 flex items-center gap-3 rounded-xl border border-line bg-surface-2 p-4"><span className="text-4xl font-semibold tracking-tight">{fmtNum(a.risk_score)}</span><div><BandBadge band={bandFor(a.risk_score)} /><div className="mt-1 text-xs text-ink-faint">asset risk (0–100)</div></div></div>
          <KV items={[["Status", <Status value={a.status} />], ["Type", a.asset_type], ["Criticality", `${a.criticality}/5`], ["Exposure", <Pill tone={{ internet: "danger", dmz: "warn", internal: "info" }[a.exposure] || "neutral"}>{titleCase(a.exposure)}</Pill>],
            ["Environment", a.environment], ["IP / host", [a.ip_address, a.hostname].filter(Boolean).join(" · ") || "–"], ["OS", a.os],
            ["Owner team", a.owner_team], ["Business unit", a.business_unit], ["Data", a.data_classification],
            ["Controls", a.controls.length ? a.controls.map((c) => `${c.control_type}${c.verified ? " ✓" : " (unverified)"}`).join(", ") : "none"],
            ["First / last seen", `${fmtDateTime(a.first_seen)} / ${fmtDateTime(a.last_seen)}`]]} />
        </Section>
        <Section title="Open findings by band" icon="pie" className="lg:col-span-2"><SeverityDonut counts={a.finding_counts} height={190} /></Section>
      </div>
      <Section flush title={`Open findings (${a.open_findings.length})`} icon="bug">
        <div className="table-wrap"><table><thead><tr><th className="th">Risk</th><th className="th">Vulnerability</th><th className="th">Component</th><th className="th">Status</th></tr></thead>
          <tbody>{a.open_findings.map((f) => (
            <tr key={f.id} className="row"><td className="td"><BandBadge band={f.risk_band} score={f.risk_score} /></td>
              <td className="td"><Link className="link" to={`/findings/${f.id}`}>{f.cve_id || f.title}</Link></td>
              <td className="td text-xs">{f.package_name ? `${f.package_name} ${f.installed_version || ""}` : f.port ? `${f.port}/${f.protocol}` : "–"}</td>
              <td className="td"><Status value={f.status} /></td></tr>))}</tbody></table></div>
      </Section>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section flush title={`Services (${a.services.length})`} icon="network">
          {a.services.length ? <div className="table-wrap"><table><thead><tr><th className="th">Port</th><th className="th">Service</th><th className="th">Product</th></tr></thead>
            <tbody>{a.services.map((s) => <tr key={`${s.port}/${s.protocol}`}><td className="td num">{s.port}/{s.protocol}</td><td className="td">{s.service}</td><td className="td text-xs">{[s.product, s.version].filter(Boolean).join(" ")}</td></tr>)}</tbody></table></div>
            : <div className="p-5"><Empty compact icon="network" title="No network services">Import an Nmap scan to record open ports.</Empty></div>}
        </Section>
        <Section flush icon="package" title={`SBOM${a.sbom ? ` – ${a.sbom.format} ${a.sbom.spec_version || ""} (${a.sbom.components.length} components)` : ""}`}>
          {a.sbom ? <div className="table-wrap max-h-72 overflow-auto"><table><thead><tr><th className="th">Component</th><th className="th">Version</th><th className="th">Ecosystem</th></tr></thead>
            <tbody>{a.sbom.components.map((c, i) => <tr key={i}><td className="td text-xs">{c.name}</td><td className="td text-xs num">{c.version}</td><td className="td text-xs">{c.ecosystem}</td></tr>)}</tbody></table></div>
            : <div className="p-5"><Empty compact icon="package" title="No SBOM imported">Upload a CycloneDX or SPDX file.</Empty></div>}
        </Section>
      </div>
      {modal === "edit" && <Modal title="Edit asset context" onClose={() => setModal(null)}>
        <AssetForm initial={a} onCancel={() => setModal(null)} onSubmit={async (body) => {
          const { name, asset_type, ip_address, hostname, ...patch } = body;
          await api(`/assets/${a.id}`, { method: "PATCH", body: { criticality: patch.criticality, exposure: patch.exposure, environment: patch.environment,
            owner_team: patch.owner_team, business_unit: patch.business_unit, data_classification: patch.data_classification } });
          toast.success("Asset context saved – findings rescored."); setModal(null); reload();
        }} /></Modal>}
      {modal === "controls" && <Modal title="Compensating controls" onClose={() => setModal(null)}><ControlsEditor asset={a} onCancel={() => setModal(null)} onDone={() => { toast.success("Controls saved – findings rescored."); setModal(null); reload(); }} /></Modal>}
    </div>
  );
}
