import { useState } from "react";
import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import { ErrorBox, KV, Loading, Modal, PageHeader, Pagination, Section, Status } from "../components/ui";
import { api, download, qs } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtDateTime, titleCase } from "../lib/format";

function Users() {
  const { data, error, loading, reload } = useApi("/users");
  const [form, setForm] = useState(null);
  const [err, setErr] = useState(null);
  const save = async (e) => {
    e.preventDefault(); setErr(null);
    try {
      if (form.id) await api(`/users/${form.id}`, { method: "PATCH", body: { role: form.role, team: form.team || null, full_name: form.full_name, ...(form.password ? { password: form.password } : {}) } });
      else await api("/users", { method: "POST", body: form });
      setForm(null); reload();
    } catch (e2) { setErr(e2.message); }
  };
  const patch = async (u, body) => { try { await api(`/users/${u.id}`, { method: "PATCH", body }); reload(); } catch (e) { alert(e.message); } };
  if (loading && !data) return <Loading />;
  return (
    <Section title="Users & roles" actions={<button className="btn-primary" onClick={() => setForm({ email: "", full_name: "", role: "analyst", team: "", password: "" })}>Add user</button>}>
      <ErrorBox error={error} />
      <table className="w-full"><thead><tr>{["User", "Role", "Team", "MFA", "Last login", "State", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody>{data?.map((u) => (
          <tr key={u.id}><td className="td">{u.full_name}<div className="text-xs text-ink-muted">{u.email}</div></td><td className="td text-sm">{titleCase(u.role)}</td>
            <td className="td text-xs">{u.team || "–"}</td><td className="td text-xs">{u.mfa_enabled ? "✓ on" : "off"}</td><td className="td text-xs num">{fmtDateTime(u.last_login)}</td>
            <td className="td text-xs">{u.locked ? <span className="text-red-800">locked</span> : u.is_active ? "active" : "disabled"}</td>
            <td className="td whitespace-nowrap"><button className="btn mr-1" onClick={() => setForm({ ...u, password: "" })}>Edit</button>
              {u.locked && <button className="btn mr-1" onClick={() => patch(u, { unlock: true })}>Unlock</button>}
              <button className="btn" onClick={() => patch(u, { is_active: !u.is_active })}>{u.is_active ? "Disable" : "Enable"}</button></td></tr>))}</tbody></table>
      {form && <Modal title={form.id ? `Edit ${form.email}` : "Add user"} onClose={() => setForm(null)}>
        <form onSubmit={save} className="space-y-3">
          {!form.id && <div><label className="label">Email</label><input className="input" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></div>}
          <div><label className="label">Full name</label><input className="input" value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} /></div>
          <div><label className="label">Role</label><select className="input" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            {["admin", "analyst", "developer", "auditor", "executive"].map((r) => <option key={r}>{r}</option>)}</select>
            <p className="mt-1 text-xs text-ink-muted">Developers only see assets they own or that belong to their team.</p></div>
          <div><label className="label">Team</label><input className="input" value={form.team || ""} onChange={(e) => setForm({ ...form, team: e.target.value })} /></div>
          <div><label className="label">{form.id ? "New password (optional)" : "Initial password"} – min. 10 chars, 3 character classes</label>
            <input className="input" type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required={!form.id} /></div>
          {err && <div className="text-sm text-red-800">{err}</div>}
          <div className="flex justify-end gap-2"><button type="button" className="btn" onClick={() => setForm(null)}>Cancel</button><button className="btn-primary">Save</button></div>
        </form></Modal>}
    </Section>
  );
}

function ApiKeys() {
  const { data, reload } = useApi("/api-keys");
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState(["scans:upload", "gate:check"]);
  const [created, setCreated] = useState(null);
  const [err, setErr] = useState(null);
  const ALL = ["scans:upload", "scans:read", "findings:read", "gate:check"];
  const create = async (e) => {
    e.preventDefault(); setErr(null);
    try { setCreated(await api("/api-keys", { method: "POST", body: { name, scopes } })); setName(""); reload(); } catch (e2) { setErr(e2.message); }
  };
  return (
    <Section title="API keys (CI/CD integration)">
      <form onSubmit={create} className="mb-3 flex flex-wrap items-end gap-3">
        <div><label className="label">Name</label><input className="input" value={name} onChange={(e) => setName(e.target.value)} required placeholder="github-actions" /></div>
        {ALL.map((s) => <label key={s} className="flex items-center gap-1 text-sm"><input type="checkbox" checked={scopes.includes(s)} onChange={(e) => setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))} />{s}</label>)}
        <button className="btn-primary">Create key</button>
      </form>
      {err && <p className="text-sm text-red-800">{err}</p>}
      {created && <div className="mb-3 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm" role="alert"><b>Copy this key now – it is shown only once:</b><pre className="mt-1 select-all break-all text-xs">{created.key}</pre></div>}
      <table className="w-full"><thead><tr>{["Name", "Prefix", "Scopes", "Created", "Last used", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody>{data?.map((k) => <tr key={k.id}><td className="td">{k.name}</td><td className="td text-xs">{k.prefix}…</td><td className="td text-xs">{k.scopes.join(", ")}</td>
          <td className="td text-xs num">{fmtDateTime(k.created_at)}</td><td className="td text-xs num">{fmtDateTime(k.last_used)}</td>
          <td className="td">{k.revoked ? <span className="text-xs text-ink-muted">revoked</span> : <button className="btn-danger" onClick={async () => { if (confirm(`Revoke ${k.name}?`)) { await api(`/api-keys/${k.id}`, { method: "DELETE" }); reload(); } }}>Revoke</button>}</td></tr>)}</tbody></table>
    </Section>
  );
}

function Audit() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState("");
  const { data, error, loading } = useApi(`/audit${qs({ page, size: 50, action })}`);
  const [verify, setVerify] = useState(null);
  return (
    <Section title="Audit log (hash-chained, tamper-evident)" actions={<div className="flex gap-2">
      <button className="btn" onClick={async () => setVerify(await api("/audit/verify"))}>Verify chain</button>
      <button className="btn" onClick={() => download("/audit/export.csv", "ivmp_audit.csv")}>Export CSV</button></div>}>
      {verify && <p className={`mb-2 text-sm ${verify.valid ? "text-emerald-800" : "text-red-800"}`} role="status">{verify.valid ? `✓ Chain intact – ${verify.checked} entries verified.` : `✕ Chain broken at entry #${verify.broken_at_id} (after ${verify.checked} valid entries).`}</p>}
      <input className="input mb-2 max-w-xs" placeholder="filter by action prefix, e.g. remediation." value={action} onChange={(e) => { setPage(1); setAction(e.target.value); }} />
      <ErrorBox error={error} />
      {loading && !data ? <Loading /> : data && <>
        <table className="w-full"><thead><tr>{["#", "When", "User", "Action", "Entity", "Details", "IP"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{data.items.map((a) => <tr key={a.id}><td className="td num text-xs">{a.id}</td><td className="td num text-xs whitespace-nowrap">{fmtDateTime(a.at)}</td><td className="td text-xs">{a.user_email || "system"}</td>
            <td className="td text-xs font-medium">{a.action}</td><td className="td text-xs">{a.entity_type ? `${a.entity_type} #${a.entity_id}` : "–"}</td>
            <td className="td max-w-md truncate text-xs text-ink-muted" title={JSON.stringify(a.details)}>{JSON.stringify(a.details)}</td><td className="td text-xs">{a.ip || "–"}</td></tr>)}</tbody></table>
        <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} /></>}
    </Section>
  );
}

function RiskConfig() {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi("/risk/config");
  const [draft, setDraft] = useState(null);
  const [msg, setMsg] = useState(null);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBox error={error} />;
  const d = draft || { weights: data.active.weights, sla_days: data.active.sla_days };
  const sum = ["w1", "w2", "w3", "w4", "w5"].reduce((s, k) => s + Number(d.weights[k]), 0);
  const save = async () => {
    setMsg(null);
    try {
      const body = { weights: Object.fromEntries(Object.entries(d.weights).map(([k, v]) => [k, Number(v)])), sla_days: Object.fromEntries(Object.entries(d.sla_days).map(([k, v]) => [k, Number(v)])) };
      const r = await api("/risk/config", { method: "PUT", body });
      setMsg({ ok: true, text: `Saved version ${r.version}; ${r.rescored_findings} findings rescored.` }); setDraft(null); reload();
    } catch (e) { setMsg({ ok: false, text: e.message }); }
  };
  const labels = { w1: "w1 · P exploit likelihood", w2: "w2 · S severity", w3: "w3 · A asset criticality", w4: "w4 · E exposure", w5: "w5 · T threat intel", w6: "w6 · C controls (subtracted)" };
  return (
    <Section title={`Risk scoring configuration (active v${data.active.version})`}>
      <p className="mb-3 text-sm num">{data.formula}</p>
      <div className="grid gap-6 md:grid-cols-2">
        <div className="space-y-2">{Object.keys(labels).map((k) => <div key={k} className="flex items-center gap-2"><label className="w-56 text-sm">{labels[k]}</label>
          <input className="input w-24 num" type="number" step="0.01" min={0} max={1} disabled={!can("config:write")} value={d.weights[k]} onChange={(e) => setDraft({ ...d, weights: { ...d.weights, [k]: e.target.value } })} /></div>)}
          <p className={`text-xs ${Math.abs(sum - 1) > 1e-6 ? "text-red-800" : "text-ink-muted"}`}>w1…w5 sum = {sum.toFixed(2)} (must be 1.00)</p></div>
        <div className="space-y-2">{Object.keys(d.sla_days).map((k) => <div key={k} className="flex items-center gap-2"><label className="w-32 text-sm">SLA {k} (days)</label>
          <input className="input w-24 num" type="number" min={0.5} step="0.5" disabled={!can("config:write")} value={d.sla_days[k]} onChange={(e) => setDraft({ ...d, sla_days: { ...d.sla_days, [k]: e.target.value } })} /></div>)}
          <ul className="mt-2 list-disc pl-5 text-xs text-ink-muted">{data.overrides.map((o) => <li key={o}>{o}</li>)}</ul></div>
      </div>
      {can("config:write") && <div className="mt-3 flex gap-2"><button className="btn-primary" disabled={!draft} onClick={save}>Save new version & rescore</button><button className="btn" onClick={() => setDraft({ ...data.defaults })}>Load synopsis defaults</button></div>}
      {msg && <p className={`mt-2 text-sm ${msg.ok ? "text-emerald-800" : "text-red-800"}`}>{msg.text}</p>}
      <h3 className="mb-1 mt-4 text-xs font-medium text-ink-muted">Version history</h3>
      <table className="w-full"><tbody>{data.history.map((h) => <tr key={h.version}><td className="td text-xs">v{h.version}{h.is_active ? " (active)" : ""}</td><td className="td text-xs num">{Object.entries(h.weights).map(([k, v]) => `${k}=${v}`).join(" ")}</td><td className="td text-xs num">{fmtDateTime(h.created_at)}</td></tr>)}</tbody></table>
    </Section>
  );
}

function Anomalies() {
  const { can } = useAuth();
  const { data, reload } = useApi("/anomalies");
  const [res, setRes] = useState(null);
  return (
    <Section title="Anomaly detection (Isolation Forest on daily per-asset activity)" actions={can("anomaly:run") && <button className="btn" onClick={async () => { setRes(await api("/anomalies/run", { method: "POST" })); reload(); }}>Run now</button>}>
      {res && <p className="mb-2 text-sm">{res.status === "ok" ? `Analysed ${res.points} asset-days; ${res.alerts_created} new alert(s).` : `Not enough history yet (${res.points} asset-days, ${res.active_points} with activity) – the detector needs ≥ 30 points and ≥ 3 active days.`}</p>}
      {data && (data.items.length ? <table className="w-full"><thead><tr>{["Day", "Asset", "Score", "Signal", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody>{data.items.map((a) => <tr key={a.id}><td className="td text-xs">{a.day.slice(0, 10)}</td><td className="td text-sm">{a.asset_name}</td><td className="td num text-xs">{a.score}</td><td className="td text-xs">{a.message}</td>
          <td className="td">{a.acknowledged ? <span className="text-xs text-ink-muted">acknowledged</span> : can("anomaly:run") && <button className="btn" onClick={async () => { await api(`/anomalies/${a.id}/ack`, { method: "POST" }); reload(); }}>Acknowledge</button>}</td></tr>)}</tbody></table>
        : <p className="text-sm text-ink-muted">No anomaly alerts.</p>)}
    </Section>
  );
}

function System() {
  const info = useApi("/system/info");
  const del = useApi("/notifications/deliveries?size=20");
  return (
    <div className="space-y-4">
      <Section title="System">{info.data && <KV items={Object.entries(info.data).map(([k, v]) => [titleCase(k), typeof v === "object" ? JSON.stringify(v) : String(v)])} />}
        <p className="mt-2 text-xs text-ink-muted">Secrets (SMTP, Slack, Jira, NVD key) are configured only through environment variables on the server.</p></Section>
      <Section title="Outbound notification deliveries">{del.data && (del.data.items.length ?
        <table className="w-full"><tbody>{del.data.items.map((n) => <tr key={n.id}><td className="td text-xs">{n.channel}</td><td className="td text-xs">{n.subject}</td><td className="td"><Status value={n.status} /></td><td className="td text-xs text-ink-muted">{n.error}</td><td className="td text-xs num">{fmtDateTime(n.at)}</td></tr>)}</tbody></table>
        : <p className="text-sm text-ink-muted">No e-mail/Slack deliveries yet.</p>)}</Section>
    </div>
  );
}

export default function Admin() {
  const { can } = useAuth();
  const tabs = [["users", "Users & roles", "users:read"], ["api-keys", "API keys", "users:write"], ["audit", "Audit log", "audit:read"],
    ["risk", "Risk configuration", "dashboard:read"], ["anomalies", "Anomalies", "anomaly:read"], ["system", "System", "config:read"]].filter((t) => can(t[2]));
  return (
    <div>
      <PageHeader title="Administration" />
      <div className="mb-4 flex gap-1 border-b border-black/10">{tabs.map(([to, label]) => <NavLink key={to} to={to} className={({ isActive }) => `-mb-px border-b-2 px-3 py-1.5 text-sm ${isActive ? "border-slate-800 font-medium" : "border-transparent text-ink-muted hover:text-ink"}`}>{label}</NavLink>)}</div>
      <Routes>
        {can("users:read") && <Route path="users" element={<Users />} />}
        {can("users:write") && <Route path="api-keys" element={<ApiKeys />} />}
        <Route path="audit" element={<Audit />} />
        <Route path="risk" element={<RiskConfig />} />
        {can("anomaly:read") && <Route path="anomalies" element={<Anomalies />} />}
        {can("config:read") && <Route path="system" element={<System />} />}
        <Route path="*" element={<Navigate to={tabs[0]?.[0] || "audit"} replace />} />
      </Routes>
    </div>
  );
}
