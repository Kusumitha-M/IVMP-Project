import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { BandBadge, ErrorBox, KV, Loading, PageHeader, Section, Status } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtDateTime, fmtNum, titleCase } from "../lib/format";

export default function RemediationDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const { data: r, error, loading, reload } = useApi(`/remediations/${id}`);
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState(null);
  const [script, setScript] = useState(null);
  if (loading && !r) return <Loading />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const act = async (path, body) => {
    setMsg(null);
    try { await api(`/remediations/${r.id}/${path}`, { method: "POST", body }); setNote(""); reload(); }
    catch (e) { setMsg(e.message); }
  };
  const loadScript = async () => { try { setScript(await api(`/remediations/${r.id}/script`)); } catch (e) { setMsg(e.message); } };
  return (
    <div className="space-y-4">
      <PageHeader title={r.title} subtitle={`${titleCase(r.action_type)} · priority ${fmtNum(r.priority, 1)} · confidence ${r.confidence}`} />
      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Workflow">
          <div className="mb-3 flex items-center gap-2"><Status value={r.status} />{r.ticket_key && <a className="text-xs underline" href={r.ticket_url} target="_blank" rel="noreferrer">{r.ticket_key}</a>}</div>
          <ol className="mb-3 space-y-1 text-xs text-ink-muted">
            {["proposed", "approved", "in_progress", "resolved", "verified"].map((s) => <li key={s} className={r.status === s ? "font-semibold text-ink" : ""}>{r.status === s ? "▶ " : "· "}{titleCase(s)}{s === "verified" ? " (set automatically by rescan)" : ""}</li>)}
          </ol>
          {r.approved_at && <p className="mb-2 text-xs text-ink-muted">Approved {fmtDateTime(r.approved_at)}</p>}
          {r.status_note && <p className="mb-2 text-xs">Note: {r.status_note}</p>}
          <textarea className="input mb-2" rows={2} placeholder="Note (required to reject)" value={note} onChange={(e) => setNote(e.target.value)} />
          <div className="flex flex-wrap gap-2">
            {r.status === "proposed" && can("remediation:approve") && <button className="btn-primary" onClick={() => act("approve", { note: note || null })}>Approve</button>}
            {["proposed", "approved"].includes(r.status) && can("remediation:approve") && <button className="btn-danger" onClick={() => act("reject", { note })}>Reject</button>}
            {r.status === "approved" && can("remediation:update") && <button className="btn" onClick={() => act("status", { status: "in_progress", note: note || null })}>Start work</button>}
            {["approved", "in_progress"].includes(r.status) && can("remediation:update") && <button className="btn" onClick={() => act("status", { status: "resolved", note: note || null })}>Mark resolved (awaiting rescan)</button>}
            {["approved", "in_progress"].includes(r.status) && can("remediation:approve") && !r.ticket_key && <button className="btn" onClick={() => act("ticket")}>Create Jira ticket</button>}
          </div>
          {msg && <p className="mt-2 text-sm text-red-800" role="alert">{msg}</p>}
        </Section>
        <Section title="Recommended action" className="lg:col-span-2">
          <KV items={[r.package_name && ["Package", `${r.package_name} (${r.ecosystem})`], r.target_version && ["Target version", r.target_version],
            r.details?.installed_versions && ["Installed", r.details.installed_versions.join(", ")], ["Sources", r.sources.join(", ") || "–"],
            ["Risk reduction", `${fmtNum(r.risk_reduction)} points · effort ${r.effort}`],
            ["Impact", `open risk ${r.impact.total_risk_before} → ${r.impact.total_risk_after} (−${r.impact.total_risk_reduction_pct}%) · organisation ${fmtNum(r.impact.org_risk_before)} → ${fmtNum(r.impact.org_risk_after)}`],
            r.details?.notes?.length && ["Notes", r.details.notes.join("; ")]]} />
          <h3 className="mb-1 mt-3 text-xs font-medium text-ink-muted">Command / action (for a human operator)</h3>
          <pre className="overflow-x-auto rounded bg-slate-900 p-3 text-xs text-slate-100">{r.command || "–"}</pre>
          <div className="mt-3 grid gap-3 md:grid-cols-2 text-sm">
            <div><h3 className="text-xs font-medium text-ink-muted">Rollback</h3><p>{r.rollback || "–"}</p></div>
            <div><h3 className="text-xs font-medium text-ink-muted">Verification</h3><p>{r.verification || "–"}</p></div>
          </div>
          <div className="mt-3">
            <button className="btn" disabled={!["approved", "in_progress", "resolved", "verified"].includes(r.status)} onClick={loadScript}
              title="Available after approval">View approval-gated script text</button>
            {script && <pre className="mt-2 overflow-x-auto rounded border border-black/10 bg-slate-50 p-3 text-xs">{script}</pre>}
          </div>
        </Section>
      </div>
      <Section title={`Linked findings (${r.findings.length})`}>
        <table className="w-full"><thead><tr><th className="th">Risk</th><th className="th">Vulnerability</th><th className="th">Asset</th><th className="th">Installed</th><th className="th">Status</th></tr></thead>
          <tbody>{r.findings.map((f) => <tr key={f.id} className="hover:bg-slate-50"><td className="td"><BandBadge band={f.risk_band} score={f.risk_score} /></td>
            <td className="td"><Link className="hover:underline" to={`/findings/${f.id}`}>{f.cve_id || f.title}</Link></td><td className="td">{f.asset_name}</td>
            <td className="td text-xs">{f.installed_version || "–"}</td><td className="td"><Status value={f.status} /></td></tr>)}</tbody></table>
      </Section>
    </div>
  );
}
