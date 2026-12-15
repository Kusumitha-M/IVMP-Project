import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ContributionBars, ShapBars } from "../components/charts";
import Icon from "../components/icons";
import { BandBadge, Callout, ErrorBox, KV, Modal, PageHeader, PageSkeleton, Pill, Section, Status } from "../components/ui";
import { useToast } from "../lib/toast";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtDate, fmtDateTime, fmtNum, fmtPct, titleCase } from "../lib/format";

const SOURCE_TEXT = {
  observed_kev: "Already listed in CISA KEV – exploitation observed (P = 1.0)",
  model_blend: "0.7 × calibrated ML model + 0.3 × calibrated EPSS",
  model_only: "Calibrated ML model (no EPSS score available)",
  fallback_epss: "Calibrated EPSS only (model could not score)",
  fallback_epss_raw: "Raw EPSS (no trained model loaded)",
  fallback_heuristic: "Heuristic fallback (no model and no EPSS)",
  rule_table_non_cve: "Rule table for non-CVE findings (CWE / severity)",
};

function ActionModal({ kind, finding, onClose, onDone }) {
  const [form, setForm] = useState({ status: "in_progress", reason: "", score: finding.risk_score, justification: "", feedback: "", days: 30 });
  const [error, setError] = useState(null);
  const toast = useToast();
  const submit = async (e) => {
    e.preventDefault(); setError(null);
    try {
      if (kind === "status") await api(`/findings/${finding.id}/status`, { method: "POST", body: { status: form.status, reason: form.reason } });
      if (kind === "override") await api(`/findings/${finding.id}/override`, { method: "POST", body: { score: Number(form.score), justification: form.justification, feedback: form.feedback || null } });
      if (kind === "accept") await api(`/findings/${finding.id}/accept-risk`, { method: "POST", body: { justification: form.justification, days: Number(form.days) } });
      toast.success({ status: "Status updated.", override: "Risk score overridden – recorded in the audit log.", accept: "Risk acceptance requested – awaiting a second approver." }[kind]);
      onDone();
    } catch (err) { setError(err.message); }
  };
  const ch = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  return (
    <Modal title={{ status: "Change status", override: "Override risk score", accept: "Request risk acceptance" }[kind]} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        {kind === "status" && <>
          <div><label className="label">New status</label><select className="input" value={form.status} onChange={ch("status")}>
            {["open", "in_progress", "false_positive"].map((s) => <option key={s} value={s}>{titleCase(s)}</option>)}</select>
            <p className="mt-1.5 text-xs text-ink-faint">“Fixed” cannot be set manually – a rescan verifies fixes.</p></div>
          <div><label className="label">Reason</label><input className="input" value={form.reason} onChange={ch("reason")} required minLength={3} /></div>
        </>}
        {kind === "override" && <>
          <div><label className="label">New score (0–100)</label><input className="input" type="number" min={0} max={100} step={0.1} value={form.score} onChange={ch("score")} required /></div>
          <div><label className="label">Model feedback</label><select className="input" value={form.feedback} onChange={ch("feedback")}>
            <option value="">None</option><option value="too_high">Score too high</option><option value="too_low">Score too low</option></select></div>
        </>}
        {kind === "accept" && <div><label className="label">Duration (days, max 365)</label><input className="input" type="number" min={1} max={365} value={form.days} onChange={ch("days")} /></div>}
        {kind !== "status" && <div><label className="label">Justification (min. 20 characters, recorded in the audit log)</label>
          <textarea className="input" rows={3} value={form.justification} onChange={ch("justification")} required minLength={20} /></div>}
        {error && <Callout tone="danger" icon="alertCircle">{error}</Callout>}
        <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button><button className="btn-primary">Submit</button></div>
      </form>
    </Modal>
  );
}

export default function FindingDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const { data: f, error, loading, reload } = useApi(`/findings/${id}`);
  const [modal, setModal] = useState(null);
  if (loading && !f) return <PageSkeleton />;
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  const r = f.risk, ti = f.threat_intel, pred = f.prediction;
  const open = ["new", "open", "in_progress", "reopened"].includes(f.status);
  return (
    <div className="space-y-4">
      <Link to="/findings" className="mb-3 inline-flex items-center gap-1 text-xs font-medium text-ink-faint hover:text-ink"><Icon name="chevronLeft" size={14} />All vulnerabilities</Link>
      <PageHeader title={f.cve_id || f.title} icon="bug" subtitle={`${f.cve_id ? f.title + " · " : ""}${f.asset.name}`}
        actions={<>
          {can("findings:write") && <button className="btn" onClick={() => setModal("status")}><Icon name="refresh" size={15} />Change status</button>}
          {can("findings:override") && <button className="btn" onClick={() => setModal("override")}><Icon name="sliders" size={15} />Override score</button>}
          {can("risk_acceptance:request") && open && <button className="btn" onClick={() => setModal("accept")}><Icon name="clipboardCheck" size={15} />Accept risk…</button>}
        </>} />
      {ti?.kev && open && <Callout tone="danger" icon="flame" title="Known exploited vulnerability">Listed in CISA KEV since {ti.kev.date_added}{ti.kev.ransomware_use ? " and used in ransomware campaigns" : ""}. Treat as top priority.</Callout>}
      <div className="grid gap-4 lg:grid-cols-3">
        <Section title="Risk" icon="gauge">
          <div className="mb-4 flex items-center gap-4 rounded-xl border border-line bg-surface-2 p-4">
            <span className="text-5xl font-semibold tracking-tight">{fmtNum(f.risk_score)}</span>
            <div className="space-y-1.5"><BandBadge band={f.risk_band} /><div><Status value={f.status} /></div></div>
          </div>
          <KV items={[
            ["Due (SLA)", fmtDate(f.due_date)], ["First seen", fmtDateTime(f.first_seen)], ["Last seen", fmtDateTime(f.last_seen)],
            f.fixed_at && ["Fixed (verified)", fmtDateTime(f.fixed_at)], f.reopen_count > 0 && ["Re-opened", `${f.reopen_count}×`],
            r?.override_rule && ["Override rule", r.override_rule], r?.analyst_override && ["Analyst override", "yes – see history below"],
          ]} />
        </Section>
        <Section title="Score breakdown" icon="layers" className="lg:col-span-2">
          {r ? <>
            <p className="mb-3 rounded-lg bg-surface-2 p-3 font-mono text-[11px] leading-relaxed text-ink-muted num">Risk = 100 × clamp({["w1", "w2", "w3", "w4", "w5"].map((w, i) => `${r.weights[w]}·${"PSAET"[i]}`).join(" + ")} − {r.weights.w6}·C)
              &nbsp;= 100 × clamp({r.weights.w1}·{fmtNum(r.p, 4)} + {r.weights.w2}·{fmtNum(r.s, 2)} + {r.weights.w3}·{fmtNum(r.a, 2)} + {r.weights.w4}·{fmtNum(r.e, 2)} + {r.weights.w5}·{fmtNum(r.t, 2)} − {r.weights.w6}·{fmtNum(r.c, 2)}) = {fmtNum(r.raw_score)}{r.override_rule ? ` → ${fmtNum(r.final_score)} (${r.override_rule})` : ""}</p>
            <ContributionBars contributions={r.explanation?.contributions} />
            <p className="mt-2 text-xs text-ink-faint">Threat component: {r.explanation?.threat_reason || "–"} · Controls: {(r.explanation?.controls || []).join(", ") || "none verified"} · weights v{r.weights_version}</p>
          </> : <p className="text-sm text-ink-muted">Not scored (finding is closed).</p>}
        </Section>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Exploit likelihood (P) – ML prediction" icon="brain">
          {r && <KV items={[["P used in score", fmtPct(r.p, 3)], ["Source", SOURCE_TEXT[r.p_source] || r.p_source]]} />}
          {pred && <div className="mt-3"><KV items={[
            ["Model", pred.model_version], ["Calibrated model P(KEV ≤ 30 d)", fmtPct(pred.p_ml, 3)],
            ["Calibrated EPSS", fmtPct(pred.p_epss_cal, 3)], ["Raw EPSS", pred.epss_raw !== null ? pred.epss_raw?.toFixed(5) : "–"],
          ]} />
            {pred.top_factors?.length > 0 && <div className="mt-3"><h3 className="eyebrow mb-2">Why (SHAP – contribution to the model's log-odds)</h3><ShapBars factors={pred.top_factors} /></div>}
          </div>}
          {!pred && f.cve_id && <p className="mt-2 text-sm text-ink-faint">No model prediction stored.</p>}
        </Section>
        <Section title="Threat intelligence" icon="globe">
          {ti ? <div className="space-y-3 text-sm">
            <KV items={[
              ["CISA KEV", ti.kev ? <span className="font-medium text-danger-ink">⚠ Known exploited – added {ti.kev.date_added}{ti.kev.ransomware_use ? " · used in ransomware" : ""}</span> : "Not listed"],
              ti.kev?.required_action && ["Required action", ti.kev.required_action],
              ["EPSS", ti.epss.length ? ti.epss.map((e) => `${e.epss.toFixed(4)} (pct ${(e.percentile * 100).toFixed(1)}) on ${e.date}`).join(" · ") : "No score"],
              ["Public exploits", ti.exploits.length ? ti.exploits.map((e) => `${e.source} #${e.id}${e.date ? ` (${e.date})` : ""}`).join(", ") : "None known"],
              ["Weakness (CWE)", ti.cwes.length ? ti.cwes.map((c) => `${c.cwe_id} ${c.name}`).join("; ") : f.cwe_id || "–"],
            ]} />
            {ti.attack_techniques.length > 0 && <div><h3 className="eyebrow mb-2">MITRE ATT&CK techniques (via CWE → CAPEC)</h3>
              <AttackList items={ti.attack_techniques} /></div>}
          </div> : <p className="text-sm text-ink-muted">Non-CVE finding – no CVE threat intelligence.</p>}
        </Section>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Section title="Remediation" icon="wrench">
          {f.remediations.length ? f.remediations.map((rm) => (
            <div key={rm.id} className="mb-3 rounded-xl border border-line bg-surface-2 p-3.5 last:mb-0">
              <div className="flex items-start justify-between gap-2"><Link to={`/remediations/${rm.id}`} className="link">{rm.title}</Link><Status value={rm.status} /></div>
              <div className="mt-1 text-xs text-ink-faint">{titleCase(rm.action_type)} · confidence: {rm.confidence} · sources: {rm.sources.join(", ") || "–"}</div>
              {rm.command && <pre className="code mt-2">{rm.command}</pre>}
            </div>
          )) : <p className="text-sm text-ink-muted">No recommendation (finding closed).</p>}
        </Section>
        <Section title="Details" icon="info">
          <KV items={[
            ["Asset", <Link className="link" to={`/assets/${f.asset.id}`}>{f.asset.name}</Link>],
            ["Asset context", `criticality ${f.asset.criticality}/5 · ${f.asset.exposure} · ${f.asset.environment}`],
            f.package_name && ["Package", `${f.package_name} ${f.installed_version || ""} (${f.ecosystem || "?"})`],
            f.fixed_version_scanner && ["Scanner fixed version", f.fixed_version_scanner],
            f.port && ["Port", `${f.port}/${f.protocol}`], f.target && ["Location", f.target],
            ["Scanner", `${f.scanner} · ${f.scanner_severity || "–"}${f.scanner_score ? ` (CVSS ${f.scanner_score})` : ""}`],
            f.cve && ["CVSS (NVD)", f.cve.cvss_score ? `${f.cve.cvss_score} ${f.cve.cvss_vector || ""}` : f.cve.source === "stub" ? "not yet in local NVD copy" : "–"],
          ]} />
          {(f.cve?.description || f.description) && <p className="mt-4 whitespace-pre-line text-sm leading-relaxed text-ink-muted">{(f.cve?.description || f.description).slice(0, 1200)}</p>}
        </Section>
      </div>
      <Section title="History" icon="clock" flush>
        <div className="table-wrap"><table><thead><tr><th className="th">When</th><th className="th">Event</th><th className="th">Detail</th></tr></thead><tbody>
          {[...f.events.map((e) => ({ at: e.at, ev: `${titleCase(e.from || "–")} → ${titleCase(e.to)}`, d: e.reason })),
            ...f.observations.map((o) => ({ at: o.seen_at, ev: "Observed by scan", d: `#${o.scan_id} ${o.filename}` })),
            ...f.overrides.map((o) => ({ at: o.at, ev: `Score override → ${o.score}${o.active ? "" : " (inactive)"}`, d: o.justification })),
            ...f.acceptances.map((a) => ({ at: a.expires_at, ev: `Risk acceptance ${a.status}`, d: `${a.justification} (until ${fmtDate(a.expires_at)})` }))]
            .sort((a, b) => (a.at < b.at ? 1 : -1)).map((h, i) => (
              <tr key={i} className="row"><td className="td num whitespace-nowrap text-xs text-ink-muted">{fmtDateTime(h.at)}</td><td className="td text-sm font-medium">{h.ev}</td><td className="td text-xs text-ink-muted">{h.d}</td></tr>))}
        </tbody></table></div>
      </Section>
      {modal && <ActionModal kind={modal} finding={f} onClose={() => setModal(null)} onDone={() => { setModal(null); reload(); }} />}
    </div>
  );
}

const ATTACK_CAP = 12;
function AttackList({ items }) {
  const [all, setAll] = useState(false);
  const shown = all ? items : items.slice(0, ATTACK_CAP);
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {shown.map((t) => <Pill key={t.id} tone="violet">{t.id} {t.name}</Pill>)}
      {items.length > ATTACK_CAP && <button className="text-xs font-medium text-accent-ink hover:underline" onClick={() => setAll(!all)}>
        {all ? "show fewer" : `+${items.length - ATTACK_CAP} more`}</button>}
    </div>
  );
}
