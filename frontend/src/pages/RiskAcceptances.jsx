import { useState } from "react";
import { Link } from "react-router-dom";
import Icon from "../components/icons";
import { BandBadge, Callout, Empty, ErrorBox, Loading, Modal, PageHeader, Pagination, Segmented, Status } from "../components/ui";
import { api, qs } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { daysUntil, fmtDate } from "../lib/format";
import { useToast } from "../lib/toast";

function DecisionModal({ item, approve, onClose, onDone }) {
  const [note, setNote] = useState("");
  const [err, setErr] = useState(null);
  const submit = async (e) => {
    e.preventDefault(); setErr(null);
    try { await api(`/risk-acceptances/${item.id}/decision`, { method: "POST", body: { approve, note: note || null } }); onDone(approve); }
    catch (x) { setErr(x.message); }
  };
  return (
    <Modal title={approve ? "Approve risk acceptance" : "Reject risk acceptance"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <p className="text-sm text-ink-muted">{item.finding?.cve_id || item.finding?.title} on {item.finding?.asset_name} – requested by {item.requested_by}.</p>
        <div><label className="label" htmlFor="note">{approve ? "Approval note (optional)" : "Reason for rejection"}</label>
          <textarea id="note" className="input" rows={3} value={note} onChange={(e) => setNote(e.target.value)} required={!approve} /></div>
        {err && <Callout tone="danger" icon="alertCircle">{err}</Callout>}
        <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={onClose}>Cancel</button>
          <button className={approve ? "btn-primary" : "btn-danger"}>{approve ? "Approve" : "Reject"}</button></div>
      </form>
    </Modal>
  );
}

export default function RiskAcceptances() {
  const { can, user } = useAuth();
  const toast = useToast();
  const [status, setStatus] = useState("pending");
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi(`/risk-acceptances${qs({ status, page, size: 50 })}`);
  const [decide, setDecide] = useState(null);
  return (
    <div className="space-y-4">
      <PageHeader title="Risk acceptance" eyebrow="Remediation" icon="clipboardCheck"
        subtitle="Time-limited exceptions. A different approver must decide (four-eyes principle); expired acceptances re-open automatically." />
      <Segmented label="Status filter" value={status} onChange={(v) => { setPage(1); setStatus(v); }}
        options={[["pending", "Pending"], ["approved", "Approved"], ["rejected", "Rejected"], ["expired", "Expired"], ["", "All"]]} />
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <div className="card"><Loading rows={5} /></div> : data && (
        <div className="card overflow-hidden p-0">
          {data.items.length ? <div className="table-wrap"><table><thead><tr><th className="th">Finding</th><th className="th">Justification</th><th className="th">Requested by</th><th className="th">Expires</th><th className="th">Status</th><th className="th"><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>{data.items.map((a) => { const d = daysUntil(a.expires_at); return (
              <tr key={a.id} className="row">
                <td className="td">{a.finding && <><div className="flex items-center gap-2"><BandBadge band={a.finding.risk_band} score={a.finding.risk_score} /><Link className="link" to={`/findings/${a.finding.id}`}>{a.finding.cve_id || a.finding.title}</Link></div><div className="mt-0.5 text-xs text-ink-faint">{a.finding.asset_name}</div></>}</td>
                <td className="td max-w-md text-sm">{a.justification}{a.decision_note && <div className="mt-1 text-xs text-ink-faint">Decision: {a.decision_note}</div>}</td>
                <td className="td text-xs">{a.requested_by}{a.approver && <div className="text-ink-faint">decided by {a.approver}</div>}</td>
                <td className="td whitespace-nowrap text-xs"><span className="num">{fmtDate(a.expires_at)}</span>{a.status === "approved" && d !== null && d >= 0 && <div className="text-ink-faint">{d} d left</div>}</td>
                <td className="td"><Status value={a.status} /></td>
                <td className="td whitespace-nowrap">{a.status === "pending" && can("remediation:approve") && a.requested_by !== user.email && <div className="flex gap-1.5">
                  <button className="btn btn-sm" onClick={() => setDecide({ item: a, approve: true })}><Icon name="check" size={13} />Approve</button>
                  <button className="btn-danger btn-sm" onClick={() => setDecide({ item: a, approve: false })}>Reject</button></div>}</td></tr>); })}</tbody></table></div>
            : <div className="p-6"><Empty icon="clipboardCheck" title="Nothing here.">No risk acceptances with this status.</Empty></div>}
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </div>
      )}
      {decide && <DecisionModal {...decide} onClose={() => setDecide(null)} onDone={(ok) => { setDecide(null); toast.success(ok ? "Risk acceptance approved." : "Risk acceptance rejected."); reload(); }} />}
    </div>
  );
}
