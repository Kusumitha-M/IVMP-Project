import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import Icon from "../components/icons";
import { BandBadge, Callout, ErrorBox, KV, PageHeader, PageSkeleton, Pill, ProgressBar, Section, Status } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtDateTime, fmtNum, titleCase } from "../lib/format";
import { useToast } from "../lib/toast";
import { LIFECYCLE, STAGE } from "./Remediations";

function Timeline({ r }) {
  const idx = LIFECYCLE.indexOf(r.status);
  const when = { proposed: r.created_at, approved: r.approved_at };
  return (
    <ol className="relative space-y-0">
      {LIFECYCLE.map((s, i) => {
        const done = r.status !== "rejected" && i < idx, current = i === idx;
        const tone = done ? "success" : current ? STAGE[s].tone : "neutral";
        return (
          <li key={s} className="relative flex gap-3 pb-5 last:pb-0">
            {i < LIFECYCLE.length - 1 && <span className={`absolute left-[15px] top-8 h-[calc(100%-1.75rem)] w-0.5 ${done ? "bg-success/60" : "bg-line"}`} />}
            <span className={`tone-${tone} relative z-[1] flex h-8 w-8 shrink-0 items-center justify-center rounded-full ${current ? "ring-4 ring-[rgb(var(--c)/.18)]" : ""}`}
              style={{ background: done || current ? "rgb(var(--c))" : "rgb(var(--surface-3))", color: done || current ? "white" : "rgb(var(--ink-faint))" }}>
              <Icon name={done ? "check" : STAGE[s].icon} size={15} strokeWidth={2} />
            </span>
            <div className="min-w-0 pt-1">
              <div className={`text-sm font-medium ${done || current ? "text-ink" : "text-ink-faint"}`}>{STAGE[s].label}{current && <Pill tone={STAGE[s].tone} className="ml-2">current</Pill>}</div>
              <div className="text-xs text-ink-faint">{s === "verified" ? "set automatically when a rescan no longer finds the issue" : when[s] ? fmtDateTime(when[s]) : current && r.updated_at ? `since ${fmtDateTime(r.updated_at)}` : STAGE[s].sub}</div>
            </div>
          </li>
        );
      })}
      {r.status === "rejected" && <li className="mt-3"><Callout tone="neutral" icon="ban" title="Rejected">{r.status_note || "No reason recorded."}</Callout></li>}
    </ol>
  );
}

export default function RemediationDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const toast = useToast();
  const { data: r, error, loading, reload } = useApi(`/remediations/${id}`);
  const [note, setNote] = useState("");
  const [msg, setMsg] = useState(null);
  const [script, setScript] = useState(null);
  if (loading && !r) return <PageSkeleton />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const act = async (path, body, done) => {
    setMsg(null);
    try { await api(`/remediations/${r.id}/${path}`, { method: "POST", body }); setNote(""); toast.success(done); reload(); }
    catch (e) { setMsg(e.message); }
  };
  const loadScript = async () => { try { setScript(await api(`/remediations/${r.id}/script`)); } catch (e) { setMsg(e.message); } };
  const imp = r.impact;
  return (
    <div className="space-y-4">
      <Link to="/remediations" className="inline-flex items-center gap-1 text-xs font-medium text-ink-faint hover:text-ink"><Icon name="chevronLeft" size={14} />All recommendations</Link>
      <PageHeader title={r.title} icon="wrench" subtitle={`${titleCase(r.action_type)} · priority ${fmtNum(r.priority, 1)} · confidence ${r.confidence}`}
        actions={<><Status value={r.status} />{r.ticket_key && <a className="btn btn-sm" href={r.ticket_url} target="_blank" rel="noreferrer"><Icon name="ticket" size={14} />{r.ticket_key}</a>}</>} />

      <div className="grid gap-4 sm:grid-cols-3">
        <div className="card p-4"><div className="eyebrow">Risk reduction</div><div className="mt-1 text-2xl font-semibold">{fmtNum(r.risk_reduction)} <span className="text-sm font-normal text-ink-faint">points</span></div><div className="text-xs text-ink-faint">effort: {r.effort}</div></div>
        <div className="card p-4"><div className="eyebrow">Open risk after fix</div><div className="mt-1 text-2xl font-semibold num">{imp.total_risk_after} <span className="text-sm font-normal text-success-ink">−{imp.total_risk_reduction_pct}%</span></div>
          <ProgressBar value={imp.total_risk_after} max={imp.total_risk_before} tone="success" className="mt-2 h-1.5" label="Remaining open risk" /></div>
        <div className="card p-4"><div className="eyebrow">Organisation risk</div><div className="mt-1 text-2xl font-semibold">{fmtNum(imp.org_risk_after)} <span className="text-sm font-normal text-ink-faint">from {fmtNum(imp.org_risk_before)}</span></div></div>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Workflow" icon="workflow">
          <Timeline r={r} />
          {r.status_note && r.status !== "rejected" && <p className="mt-4 rounded-lg bg-surface-2 p-2.5 text-xs text-ink-muted">Note: {r.status_note}</p>}
          <div className="mt-5 border-t border-line pt-4">
            <textarea className="input mb-2" rows={2} placeholder="Note (required to reject)" aria-label="Workflow note" value={note} onChange={(e) => setNote(e.target.value)} />
            <div className="flex flex-wrap gap-2">
              {r.status === "proposed" && can("remediation:approve") && <button className="btn-primary" onClick={() => act("approve", { note: note || null }, "Remediation approved.")}><Icon name="check" size={15} />Approve</button>}
              {["proposed", "approved"].includes(r.status) && can("remediation:approve") && <button className="btn-danger" onClick={() => act("reject", { note }, "Remediation rejected.")}>Reject</button>}
              {r.status === "approved" && can("remediation:update") && <button className="btn" onClick={() => act("status", { status: "in_progress", note: note || null }, "Work started.")}><Icon name="play" size={14} />Start work</button>}
              {["approved", "in_progress"].includes(r.status) && can("remediation:update") && <button className="btn" onClick={() => act("status", { status: "resolved", note: note || null }, "Marked resolved – a rescan will verify the fix.")}>Mark resolved (awaiting rescan)</button>}
              {["approved", "in_progress"].includes(r.status) && can("remediation:approve") && !r.ticket_key && <button className="btn" onClick={() => act("ticket", undefined, "Jira ticket created.")}><Icon name="ticket" size={14} />Create Jira ticket</button>}
            </div>
            {msg && <div className="mt-3"><Callout tone="danger" icon="alertCircle">{msg}</Callout></div>}
          </div>
        </Section>
        <Section title="Recommended action" icon="sparkles" className="lg:col-span-2">
          <KV items={[r.package_name && ["Package", `${r.package_name} (${r.ecosystem})`], r.target_version && ["Target version", <span className="font-mono text-xs">{r.target_version}</span>],
            r.details?.installed_versions && ["Installed", r.details.installed_versions.join(", ")], ["Sources", r.sources.join(", ") || "–"],
            ["Impact", `open risk ${imp.total_risk_before} → ${imp.total_risk_after} (−${imp.total_risk_reduction_pct}%) · organisation ${fmtNum(imp.org_risk_before)} → ${fmtNum(imp.org_risk_after)}`],
            r.details?.notes?.length && ["Notes", r.details.notes.join("; ")]]} />
          <h3 className="eyebrow mb-1.5 mt-5">Command / action (for a human operator)</h3>
          <pre className="code">{r.command || "–"}</pre>
          <div className="mt-4 grid gap-3 text-sm md:grid-cols-2">
            <div className="rounded-xl border border-line bg-surface-2 p-3"><h3 className="eyebrow mb-1 flex items-center gap-1.5"><Icon name="refresh" size={12} />Rollback</h3><p className="text-ink-muted">{r.rollback || "–"}</p></div>
            <div className="rounded-xl border border-line bg-surface-2 p-3"><h3 className="eyebrow mb-1 flex items-center gap-1.5"><Icon name="rescan" size={12} />Verification</h3><p className="text-ink-muted">{r.verification || "–"}</p></div>
          </div>
          <div className="mt-4">
            <button className="btn" disabled={!["approved", "in_progress", "resolved", "verified"].includes(r.status)} onClick={loadScript} title="Available after approval">
              <Icon name="lock" size={14} />View approval-gated script text</button>
            {script && <pre className="code mt-2">{script}</pre>}
          </div>
        </Section>
      </div>
      <Section flush title={`Linked findings (${r.findings.length})`} icon="bug">
        <div className="table-wrap"><table><thead><tr><th className="th">Risk</th><th className="th">Vulnerability</th><th className="th">Asset</th><th className="th">Installed</th><th className="th">Status</th></tr></thead>
          <tbody>{r.findings.map((f) => <tr key={f.id} className="row"><td className="td"><BandBadge band={f.risk_band} score={f.risk_score} /></td>
            <td className="td"><Link className="link" to={`/findings/${f.id}`}>{f.cve_id || f.title}</Link></td><td className="td text-ink-muted">{f.asset_name}</td>
            <td className="td font-mono text-xs">{f.installed_version || "–"}</td><td className="td"><Status value={f.status} /></td></tr>)}</tbody></table></div>
      </Section>
    </div>
  );
}
