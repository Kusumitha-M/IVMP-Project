import { useState } from "react";
import { Link } from "react-router-dom";
import { BandBadge, ErrorBox, Loading, PageHeader, Pagination, Status } from "../components/ui";
import { api, qs } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtDate } from "../lib/format";

export default function RiskAcceptances() {
  const { can, user } = useAuth();
  const [status, setStatus] = useState("pending");
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi(`/risk-acceptances${qs({ status, page, size: 50 })}`);
  const [msg, setMsg] = useState(null);
  const decide = async (id, approve) => {
    const note = window.prompt(approve ? "Approval note (optional)" : "Reason for rejection") ?? null;
    if (!approve && !note) return;
    try { await api(`/risk-acceptances/${id}/decision`, { method: "POST", body: { approve, note } }); setMsg(null); reload(); } catch (e) { setMsg(e.message); }
  };
  return (
    <div className="space-y-3">
      <PageHeader title="Risk acceptance" subtitle="Time-limited exceptions; a different approver must decide (four-eyes). Expired acceptances re-open automatically." />
      <select className="input w-56" value={status} onChange={(e) => { setPage(1); setStatus(e.target.value); }}>
        {["pending", "approved", "rejected", "expired", ""].map((s) => <option key={s} value={s}>{s || "all"}</option>)}</select>
      {msg && <div className="text-sm text-red-800" role="alert">{msg}</div>}
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : data && (
        <div className="card overflow-x-auto p-0">
          <table className="w-full"><thead><tr><th className="th">Finding</th><th className="th">Justification</th><th className="th">Requested by</th><th className="th">Expires</th><th className="th">Status</th><th className="th"></th></tr></thead>
            <tbody>{data.items.map((a) => (
              <tr key={a.id}><td className="td">{a.finding && <><BandBadge band={a.finding.risk_band} score={a.finding.risk_score} /> <Link className="hover:underline" to={`/findings/${a.finding.id}`}>{a.finding.cve_id || a.finding.title}</Link><div className="text-xs text-ink-muted">{a.finding.asset_name}</div></>}</td>
                <td className="td max-w-md text-sm">{a.justification}{a.decision_note && <div className="text-xs text-ink-muted">Decision: {a.decision_note}</div>}</td>
                <td className="td text-xs">{a.requested_by}{a.approver && <div className="text-ink-muted">decided by {a.approver}</div>}</td>
                <td className="td num text-xs">{fmtDate(a.expires_at)}</td><td className="td"><Status value={a.status} /></td>
                <td className="td whitespace-nowrap">{a.status === "pending" && can("remediation:approve") && a.requested_by !== user.email && <>
                  <button className="btn mr-1" onClick={() => decide(a.id, true)}>Approve</button><button className="btn-danger" onClick={() => decide(a.id, false)}>Reject</button></>}</td></tr>))}
              {!data.items.length && <tr><td colSpan={6} className="td text-ink-muted">Nothing here.</td></tr>}</tbody></table>
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </div>
      )}
    </div>
  );
}
