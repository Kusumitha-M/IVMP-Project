import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import Icon from "../components/icons";
import { Callout, Empty, ErrorBox, Loading, PageHeader, Pagination, Pill, Section, Status } from "../components/ui";
import { api } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtAgo, fmtDateTime } from "../lib/format";
import { useToast } from "../lib/toast";

function Uploader({ formats, onDone }) {
  const toast = useToast();
  const [file, setFile] = useState(null);
  const [scanner, setScanner] = useState("");
  const [busy, setBusy] = useState(false);
  const [drag, setDrag] = useState(false);
  const [msg, setMsg] = useState(null);
  const fileRef = useRef();
  const submit = async (e) => {
    e.preventDefault();
    if (!file) return;
    setBusy(true); setMsg(null);
    const form = new FormData();
    form.append("file", file);
    if (scanner) form.append("scanner", scanner);
    try {
      const r = await api("/scans", { method: "POST", form });
      toast.success(`Uploaded ${r.filename} as ${r.scanner} – processing (scan #${r.id}).`);
      setFile(null); fileRef.current.value = ""; onDone();
    } catch (err) { setMsg(err.message); }
    setBusy(false);
  };
  return (
    <form onSubmit={submit} className="space-y-3">
      <label htmlFor="file" onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)}
        onDrop={(e) => { e.preventDefault(); setDrag(false); if (e.dataTransfer.files[0]) setFile(e.dataTransfer.files[0]); }}
        className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-8 text-center transition ${drag ? "border-accent bg-accent/5" : "border-line-strong/70 hover:border-accent/60 hover:bg-surface-2"}`}>
        <span className="mb-3 flex h-12 w-12 items-center justify-center rounded-full bg-accent/10 text-accent-ink"><Icon name="upload" size={22} /></span>
        {file ? <><div className="text-sm font-semibold">{file.name}</div><div className="text-xs text-ink-faint">{(file.size / 1024).toFixed(1)} KB · click to choose another file</div></>
          : <><div className="text-sm font-semibold">Drop a scanner report here, or click to browse</div><div className="mt-1 text-xs text-ink-faint">Report file (Trivy JSON, Nmap XML, ZAP JSON/XML, OpenVAS XML, Nessus, CSV, CycloneDX, SPDX)</div></>}
        <input id="file" ref={fileRef} type="file" className="sr-only" accept=".json,.xml,.csv,.nessus" onChange={(e) => setFile(e.target.files[0])} />
      </label>
      <div className="flex flex-wrap items-end gap-3">
        <div><label className="label" htmlFor="fmt">Format</label><select id="fmt" className="input w-48" value={scanner} onChange={(e) => setScanner(e.target.value)}>
          <option value="">Auto-detect</option>{(formats || []).map((f) => <option key={f} value={f}>{f}</option>)}</select></div>
        <button className="btn-primary" disabled={!file || busy}>{busy ? <><Icon name="refresh" size={15} className="animate-spin" />Uploading…</> : <><Icon name="upload" size={15} />Upload</>}</button>
        <p className="ml-auto flex items-center gap-1.5 text-xs text-ink-faint"><Icon name="info" size={13} />Only scan systems you are authorised to test. IVMP never runs remediation automatically.</p>
      </div>
      {msg && <Callout tone="danger" icon="alertCircle">{msg}</Callout>}
    </form>
  );
}

export default function Scans() {
  const { can } = useAuth();
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi(`/scans?page=${page}&size=25`);
  const { data: formats } = useApi("/scans/formats");
  const pending = data?.items?.some((s) => ["queued", "processing"].includes(s.status));
  useEffect(() => { if (!pending) return undefined; const t = setInterval(reload, 3000); return () => clearInterval(t); }, [pending, reload]);

  return (
    <div className="space-y-4">
      <PageHeader title="Vulnerability scanning" eyebrow="Vulnerability management" icon="radar" subtitle="Import scanner reports – the format is detected automatically and every import is deduplicated, scored and verified against earlier scans."
        actions={<Link to="/verification" className="btn"><Icon name="rescan" size={15} />Rescan & verification</Link>} />
      {can("scans:upload") && <Section title="Upload scan report" icon="upload"><Uploader formats={formats} onDone={() => { setPage(1); reload(); }} /></Section>}
      <ErrorBox error={error} onRetry={reload} />
      {loading && !data ? <div className="card"><Loading rows={6} /></div> : data && (
        <Section flush title="Scan history" icon="clock" subtitle={pending ? "Processing… this list refreshes automatically" : `${data.total} import(s)`}>
          {data.items.length ? <div className="table-wrap"><table><thead><tr><th className="th">#</th><th className="th">File</th><th className="th">Format</th><th className="th">Status</th><th className="th">Result</th><th className="th">Uploaded</th><th className="th">By</th></tr></thead>
            <tbody>{data.items.map((s) => (
              <tr key={s.id} className="row"><td className="td num text-ink-faint">{s.id}</td>
                <td className="td"><div className="flex items-center gap-2"><Icon name="file" size={16} className="text-ink-faint" /><div><div className="text-sm font-medium">{s.filename}</div><div className="font-mono text-[11px] text-ink-faint">sha256 {s.file_sha256.slice(0, 12)}…</div></div></div></td>
                <td className="td"><Pill>{s.scanner}</Pill></td><td className="td"><Status value={s.status} /></td>
                <td className="td text-xs">{s.status === "completed" ? <div className="flex flex-wrap gap-1">
                  <Pill tone="info">{s.stats.findings_in_report} in report</Pill><Pill tone="accent">{s.stats.new} new</Pill><Pill>{s.stats.updated} updated</Pill>
                  {s.stats.verified_fixed > 0 && <Pill tone="success" icon="shieldCheck">{s.stats.verified_fixed} verified fixed</Pill>}
                  {s.stats.reopened > 0 && <Pill tone="warn">{s.stats.reopened} re-opened</Pill>}
                  <span className="w-full text-[11px] text-ink-faint">{s.stats.assets} asset(s){s.stats.new_assets ? ` (${s.stats.new_assets} new)` : ""}{s.stats.components ? ` · ${s.stats.components} SBOM components` : ""}{s.stats.services ? ` · ${s.stats.services} services` : ""}</span>
                </div> : s.error ? <span className="text-danger-ink">{s.error}</span> : "–"}</td>
                <td className="td whitespace-nowrap text-xs text-ink-muted" title={fmtDateTime(s.created_at)}>{fmtAgo(s.created_at)}</td><td className="td text-xs">{s.uploaded_by || s.source}</td></tr>))}</tbody></table></div>
            : <div className="p-6"><Empty icon="radar" title="No scans yet">Upload your first scanner report above.</Empty></div>}
          <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} />
        </Section>
      )}
    </div>
  );
}
