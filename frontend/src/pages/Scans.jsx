import { useEffect, useRef, useState } from "react";
import { ErrorBox, Loading, PageHeader, Pagination, Section, Status } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtDateTime } from "../lib/format";

export default function Scans() {
  const { can } = useAuth();
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi(`/scans?page=${page}&size=25`);
  const { data: formats } = useApi("/scans/formats");
  const [file, setFile] = useState(null);
  const [scanner, setScanner] = useState("");
  const [msg, setMsg] = useState(null);
  const [busy, setBusy] = useState(false);
  const fileRef = useRef();
  const pending = data?.items?.some((s) => ["queued", "processing"].includes(s.status));
  useEffect(() => { if (!pending) return; const t = setInterval(reload, 3000); return () => clearInterval(t); }, [pending, reload]);

  const submit = async (e) => {
    e.preventDefault();
    if (!file) return;
    setBusy(true); setMsg(null);
    const form = new FormData();
    form.append("file", file);
    if (scanner) form.append("scanner", scanner);
    try {
      const r = await api("/scans", { method: "POST", form });
      setMsg({ ok: true, text: `Uploaded ${r.filename} as ${r.scanner} – processing (scan #${r.id}).` });
      setFile(null); fileRef.current.value = ""; setPage(1); reload();
    } catch (err) { setMsg({ ok: false, text: err.message }); }
    setBusy(false);
  };
  return (
    <div className="space-y-4">
      <PageHeader title="Scans" subtitle="Import scanner reports – format is detected automatically" />
      {can("scans:upload") && <Section title="Upload scan report">
        <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
          <div><label className="label" htmlFor="file">Report file (Trivy JSON, Nmap XML, ZAP JSON/XML, OpenVAS XML, Nessus, CSV, CycloneDX, SPDX)</label>
            <input id="file" ref={fileRef} type="file" className="text-sm" accept=".json,.xml,.csv,.nessus" onChange={(e) => setFile(e.target.files[0])} /></div>
          <div><label className="label" htmlFor="fmt">Format</label><select id="fmt" className="input" value={scanner} onChange={(e) => setScanner(e.target.value)}>
            <option value="">Auto-detect</option>{(formats || []).map((f) => <option key={f}>{f}</option>)}</select></div>
          <button className="btn-primary" disabled={!file || busy}>{busy ? "Uploading…" : "Upload"}</button>
        </form>
        {msg && <p className={`mt-2 text-sm ${msg.ok ? "text-emerald-800" : "text-red-800"}`} role="status">{msg.text}</p>}
        <p className="mt-2 text-xs text-ink-muted">Only scan systems you are authorised to test. IVMP never runs remediation automatically.</p>
      </Section>}
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : data && (
        <div className="card overflow-x-auto p-0">
          <table className="w-full"><thead><tr><th className="th">#</th><th className="th">File</th><th className="th">Format</th><th className="th">Status</th><th className="th">Result</th><th className="th">Uploaded</th><th className="th">By</th></tr></thead>
            <tbody>{data.items.map((s) => (
              <tr key={s.id}><td className="td num">{s.id}</td><td className="td text-sm">{s.filename}<div className="text-[11px] text-ink-muted num">sha256 {s.file_sha256.slice(0, 12)}…</div></td>
                <td className="td text-xs">{s.scanner}</td><td className="td"><Status value={s.status} /></td>
                <td className="td text-xs">{s.status === "completed" ? <>
                  {s.stats.findings_in_report} in report · {s.stats.new} new · {s.stats.updated} updated · <b>{s.stats.verified_fixed} verified fixed</b>{s.stats.reopened ? ` · ${s.stats.reopened} re-opened` : ""}
                  <br />{s.stats.assets} asset(s){s.stats.new_assets ? ` (${s.stats.new_assets} new)` : ""}{s.stats.components ? ` · ${s.stats.components} SBOM components` : ""}{s.stats.services ? ` · ${s.stats.services} services` : ""}
                </> : s.error ? <span className="text-red-800">{s.error}</span> : "–"}</td>
                <td className="td num text-xs whitespace-nowrap">{fmtDateTime(s.created_at)}</td><td className="td text-xs">{s.uploaded_by || s.source}</td></tr>))}</tbody></table>
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </div>
      )}
    </div>
  );
}
