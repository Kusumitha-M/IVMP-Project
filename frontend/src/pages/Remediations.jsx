import { useState } from "react";
import { Link } from "react-router-dom";
import { ErrorBox, Loading, PageHeader, Pagination, Section, Status } from "../components/ui";
import { api, qs } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtNum, titleCase } from "../lib/format";

export default function Remediations() {
  const { can } = useAuth();
  const [page, setPage] = useState(1);
  const [status, setStatus] = useState("proposed,approved,in_progress,resolved");
  const { data, error, loading, reload } = useApi(`/remediations${qs({ page, size: 50, status })}`);
  const [selected, setSelected] = useState([]);
  const [sim, setSim] = useState(null);
  const toggle = (id) => setSelected(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  const simulate = async () => setSim(await api("/remediations/what-if", { method: "POST", body: { remediation_ids: selected } }));
  return (
    <div className="space-y-4">
      <PageHeader title="Remediation" subtitle="Grouped, version-verified recommendations ranked by risk reduction per unit of effort. Nothing runs without human approval."
        actions={can("remediation:approve") && <button className="btn" onClick={async () => { await api("/remediations/regenerate", { method: "POST" }); reload(); }}>Regenerate</button>} />
      <div className="flex flex-wrap items-end gap-3">
        <div><label className="label">Status</label><select className="input" value={status} onChange={(e) => { setPage(1); setStatus(e.target.value); }}>
          <option value="proposed,approved,in_progress,resolved">Active</option><option value="proposed">Proposed (awaiting approval)</option>
          <option value="approved,in_progress">Approved / in progress</option><option value="verified">Verified by rescan</option><option value="rejected">Rejected</option><option value="">All</option></select></div>
        <button className="btn" disabled={!selected.length} onClick={simulate}>What-if: apply {selected.length || ""} selected</button>
      </div>
      {sim && <Section title="What-if simulation" actions={<button className="text-xs underline" onClick={() => setSim(null)}>close</button>}>
        <p className="text-sm">Applying {sim.remediations} action(s) resolves <b>{sim.findings_resolved}</b> findings. Total open risk drops from <b className="num">{sim.total_risk_before}</b> to <b className="num">{sim.total_risk_after}</b> (<b>−{sim.total_risk_reduction_pct}%</b>); organisation risk {fmtNum(sim.org_risk_before)} → {fmtNum(sim.org_risk_after)}.</p>
      </Section>}
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : data && (
        <div className="card overflow-x-auto p-0">
          <table className="w-full"><thead><tr><th className="th"></th><th className="th">Priority</th><th className="th">Action</th><th className="th">Type</th><th className="th">Confidence</th><th className="th">Risk reduction</th><th className="th">Findings</th><th className="th">Status</th></tr></thead>
            <tbody>{data.items.map((r) => (
              <tr key={r.id} className="hover:bg-slate-50">
                <td className="td"><input type="checkbox" aria-label={`select ${r.title}`} checked={selected.includes(r.id)} onChange={() => toggle(r.id)} /></td>
                <td className="td num">{fmtNum(r.priority, 1)}</td>
                <td className="td max-w-xl"><Link to={`/remediations/${r.id}`} className="font-medium hover:underline">{r.title}</Link>
                  {r.details?.assets && <div className="text-xs text-ink-muted">{r.details.assets.join(", ")}</div>}</td>
                <td className="td text-xs">{titleCase(r.action_type)}</td>
                <td className="td text-xs">{r.confidence === "verified" ? "✓ verified (OSV)" : r.confidence}</td>
                <td className="td num">{fmtNum(r.risk_reduction)}</td>
                <td className="td num text-xs">{r.open_finding_count}/{r.finding_count} open</td>
                <td className="td"><Status value={r.status} /></td></tr>))}</tbody></table>
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </div>
      )}
    </div>
  );
}
