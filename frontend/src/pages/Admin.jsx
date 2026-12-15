import { useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import Icon from "../components/icons";
import { Callout, Empty, ErrorBox, KV, Loading, Modal, PageHeader, Pagination, Pill, Section, Status, Tabs } from "../components/ui";
import { api, download, qs } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/hooks";
import { fmtAgo, fmtDateTime, titleCase } from "../lib/format";
import { useToast } from "../lib/toast";

const ROLE_TONE = { admin: "violet", analyst: "accent", developer: "info", auditor: "warn", executive: "success" };

function Users() {
  const toast = useToast();
  const { data, error, loading, reload } = useApi("/users");
  const [form, setForm] = useState(null);
  const [err, setErr] = useState(null);
  const [q, setQ] = useState("");
  const save = async (e) => {
    e.preventDefault(); setErr(null);
    try {
      if (form.id) await api(`/users/${form.id}`, { method: "PATCH", body: { role: form.role, team: form.team || null, full_name: form.full_name, ...(form.password ? { password: form.password } : {}) } });
      else await api("/users", { method: "POST", body: form });
      toast.success(form.id ? `Updated ${form.email}.` : `Created ${form.email}.`);
      setForm(null); reload();
    } catch (e2) { setErr(e2.message); }
  };
  const patch = async (u, body, done) => { try { await api(`/users/${u.id}`, { method: "PATCH", body }); toast.success(done); reload(); } catch (e) { toast.error(e); } };
  if (loading && !data) return <div className="card"><Loading /></div>;
  const rows = (data || []).filter((u) => !q || `${u.full_name} ${u.email} ${u.role} ${u.team}`.toLowerCase().includes(q.toLowerCase()));
  return (
    <Section flush title="Users & roles" icon="users" subtitle={`${data?.length ?? 0} accounts · role-based access control`}
      actions={<><input className="input w-48" placeholder="Filter users…" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter users" />
        <button className="btn-primary" onClick={() => setForm({ email: "", full_name: "", role: "analyst", team: "", password: "" })}><Icon name="plus" size={15} />Add user</button></>}>
      <ErrorBox error={error} />
      <div className="table-wrap"><table><thead><tr>{["User", "Role", "Team", "MFA", "Last login", "State", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody>{rows.map((u) => (
          <tr key={u.id} className="row">
            <td className="td"><div className="flex items-center gap-3"><span className="flex h-8 w-8 items-center justify-center rounded-full bg-surface-3 text-xs font-semibold text-ink-muted">{(u.full_name || u.email).slice(0, 2).toUpperCase()}</span>
              <div><div className="font-medium">{u.full_name || "–"}</div><div className="text-xs text-ink-faint">{u.email}</div></div></div></td>
            <td className="td"><Pill tone={ROLE_TONE[u.role] || "neutral"}>{titleCase(u.role)}</Pill></td>
            <td className="td text-xs">{u.team || "–"}</td>
            <td className="td">{u.mfa_enabled ? <Pill tone="success" icon="shieldCheck">On</Pill> : <Pill>Off</Pill>}</td>
            <td className="td text-xs text-ink-muted" title={fmtDateTime(u.last_login)}>{u.last_login ? fmtAgo(u.last_login) : "never"}</td>
            <td className="td">{u.locked ? <Pill tone="danger" icon="lock">Locked</Pill> : u.is_active ? <Status value="active" /> : <Pill>Disabled</Pill>}</td>
            <td className="td whitespace-nowrap text-right"><div className="flex justify-end gap-1.5">
              <button className="btn btn-sm" onClick={() => setForm({ ...u, password: "" })}>Edit</button>
              {u.locked && <button className="btn btn-sm" onClick={() => patch(u, { unlock: true }, `Unlocked ${u.email}.`)}>Unlock</button>}
              <button className={u.is_active ? "btn-danger btn-sm" : "btn btn-sm"} onClick={() => patch(u, { is_active: !u.is_active }, `${u.is_active ? "Disabled" : "Enabled"} ${u.email}.`)}>{u.is_active ? "Disable" : "Enable"}</button></div></td></tr>))}</tbody></table></div>
      {form && <Modal title={form.id ? `Edit ${form.email}` : "Add user"} onClose={() => setForm(null)}>
        <form onSubmit={save} className="space-y-3">
          {!form.id && <div><label className="label" htmlFor="u-email">Email</label><input id="u-email" className="input" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required /></div>}
          <div><label className="label" htmlFor="u-name">Full name</label><input id="u-name" className="input" value={form.full_name || ""} onChange={(e) => setForm({ ...form, full_name: e.target.value })} /></div>
          <div className="grid grid-cols-2 gap-3">
            <div><label className="label" htmlFor="u-role">Role</label><select id="u-role" className="input" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              {["admin", "analyst", "developer", "auditor", "executive"].map((r) => <option key={r} value={r}>{titleCase(r)}</option>)}</select></div>
            <div><label className="label" htmlFor="u-team">Team</label><input id="u-team" className="input" value={form.team || ""} onChange={(e) => setForm({ ...form, team: e.target.value })} /></div>
          </div>
          <p className="text-xs text-ink-faint">Developers only see assets they own or that belong to their team.</p>
          <div><label className="label" htmlFor="u-pw">{form.id ? "New password (optional)" : "Initial password"} – min. 10 chars, 3 character classes</label>
            <input id="u-pw" className="input" type="password" autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required={!form.id} /></div>
          {err && <Callout tone="danger" icon="alertCircle">{err}</Callout>}
          <div className="flex justify-end gap-2 pt-1"><button type="button" className="btn" onClick={() => setForm(null)}>Cancel</button><button className="btn-primary">Save</button></div>
        </form></Modal>}
    </Section>
  );
}

function ApiKeys() {
  const toast = useToast();
  const { data, reload } = useApi("/api-keys");
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState(["scans:upload", "gate:check"]);
  const [created, setCreated] = useState(null);
  const [revoke, setRevoke] = useState(null);
  const [err, setErr] = useState(null);
  const ALL = ["scans:upload", "scans:read", "findings:read", "gate:check"];
  const create = async (e) => {
    e.preventDefault(); setErr(null);
    try { setCreated(await api("/api-keys", { method: "POST", body: { name, scopes } })); setName(""); reload(); } catch (e2) { setErr(e2.message); }
  };
  return (
    <Section title="API keys (CI/CD integration)" icon="key" subtitle="Scoped keys for pipelines: upload scans and run the security gate">
      <form onSubmit={create} className="mb-4 flex flex-wrap items-end gap-3 rounded-xl border border-line bg-surface-2 p-4">
        <div className="min-w-[200px] flex-1"><label className="label" htmlFor="k-name">Name</label><input id="k-name" className="input" value={name} onChange={(e) => setName(e.target.value)} required placeholder="github-actions" /></div>
        <div className="flex flex-wrap gap-1.5">{ALL.map((s) => <label key={s} className={`pill cursor-pointer ${scopes.includes(s) ? "tone-accent" : "tone-neutral"}`}>
          <input type="checkbox" className="sr-only" checked={scopes.includes(s)} onChange={(e) => setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))} />{scopes.includes(s) && <Icon name="check" size={11} />}{s}</label>)}</div>
        <button className="btn-primary"><Icon name="plus" size={15} />Create key</button>
      </form>
      {err && <div className="mb-3"><Callout tone="danger" icon="alertCircle">{err}</Callout></div>}
      {created && <div className="mb-4"><Callout tone="warn" icon="key" title="Copy this key now – it is shown only once"><pre className="mt-1 select-all break-all font-mono text-xs text-ink">{created.key}</pre></Callout></div>}
      <div className="table-wrap rounded-lg border border-line"><table><thead><tr>{["Name", "Prefix", "Scopes", "Created", "Last used", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody>{data?.map((k) => <tr key={k.id} className="row"><td className="td font-medium">{k.name}</td><td className="td font-mono text-xs">{k.prefix}…</td><td className="td"><div className="flex flex-wrap gap-1">{k.scopes.map((s) => <Pill key={s}>{s}</Pill>)}</div></td>
          <td className="td text-xs num text-ink-muted">{fmtDateTime(k.created_at)}</td><td className="td text-xs num text-ink-muted">{k.last_used ? fmtAgo(k.last_used) : "never"}</td>
          <td className="td text-right">{k.revoked ? <Pill>Revoked</Pill> : <button className="btn-danger btn-sm" onClick={() => setRevoke(k)}>Revoke</button>}</td></tr>)}
          {data && !data.length && <tr><td className="td text-ink-faint" colSpan={6}>No API keys yet.</td></tr>}</tbody></table></div>
      {revoke && <Modal title={`Revoke ${revoke.name}?`} onClose={() => setRevoke(null)}>
        <p className="text-sm text-ink-muted">Pipelines using this key will stop working immediately. This cannot be undone.</p>
        <div className="mt-5 flex justify-end gap-2"><button className="btn" onClick={() => setRevoke(null)}>Cancel</button>
          <button className="btn-danger" onClick={async () => { try { await api(`/api-keys/${revoke.id}`, { method: "DELETE" }); toast.success(`Revoked ${revoke.name}.`); reload(); } catch (e) { toast.error(e); } setRevoke(null); }}>Revoke key</button></div>
      </Modal>}
    </Section>
  );
}

function Audit() {
  const [page, setPage] = useState(1);
  const [action, setAction] = useState("");
  const { data, error, loading } = useApi(`/audit${qs({ page, size: 50, action })}`);
  const [verify, setVerify] = useState(null);
  return (
    <Section flush title="Audit log" icon="audit" subtitle="Hash-chained and tamper-evident: every entry includes the hash of the previous one"
      actions={<>
        <button className="btn" onClick={async () => setVerify(await api("/audit/verify"))}><Icon name="shieldCheck" size={15} />Verify chain</button>
        <button className="btn" onClick={() => download("/audit/export.csv", "ivmp_audit.csv")}><Icon name="download" size={15} />Export CSV</button></>}>
      <div className="space-y-3 border-b border-line px-5 py-3">
        {verify && <Callout tone={verify.valid ? "success" : "danger"} icon={verify.valid ? "shieldCheck" : "alert"}>{verify.valid ? `✓ Chain intact – ${verify.checked} entries verified.` : `✕ Chain broken at entry #${verify.broken_at_id} (after ${verify.checked} valid entries).`}</Callout>}
        <div className="relative max-w-sm"><Icon name="filter" size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
          <input className="input pl-9" placeholder="Filter by action prefix, e.g. remediation." aria-label="Filter by action prefix" value={action} onChange={(e) => { setPage(1); setAction(e.target.value); }} /></div>
      </div>
      <ErrorBox error={error} />
      {loading && !data ? <div className="p-5"><Loading rows={6} /></div> : data && <>
        <div className="table-wrap"><table><thead><tr>{["#", "When", "User", "Action", "Entity", "Details", "IP"].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
          <tbody>{data.items.map((a) => <tr key={a.id} className="row"><td className="td num text-xs text-ink-faint">{a.id}</td><td className="td num whitespace-nowrap text-xs text-ink-muted">{fmtDateTime(a.at)}</td><td className="td text-xs">{a.user_email || <span className="text-ink-faint">system</span>}</td>
            <td className="td"><span className="font-mono text-xs font-medium text-accent-ink">{a.action}</span></td><td className="td text-xs">{a.entity_type ? `${a.entity_type} #${a.entity_id}` : "–"}</td>
            <td className="td max-w-md truncate font-mono text-[11px] text-ink-faint" title={JSON.stringify(a.details)}>{JSON.stringify(a.details)}</td><td className="td font-mono text-xs text-ink-muted">{a.ip || "–"}</td></tr>)}</tbody></table></div>
        <Pagination page={data.page} size={data.size} total={data.total} onPage={setPage} /></>}
    </Section>
  );
}

function RiskConfig() {
  const { can } = useAuth();
  const toast = useToast();
  const { data, error, loading, reload } = useApi("/risk/config");
  const [draft, setDraft] = useState(null);
  const [msg, setMsg] = useState(null);
  if (loading && !data) return <div className="card"><Loading /></div>;
  if (error) return <ErrorBox error={error} />;
  const d = draft || { weights: data.active.weights, sla_days: data.active.sla_days };
  const sum = ["w1", "w2", "w3", "w4", "w5"].reduce((s, k) => s + Number(d.weights[k]), 0);
  const save = async () => {
    setMsg(null);
    try {
      const body = { weights: Object.fromEntries(Object.entries(d.weights).map(([k, v]) => [k, Number(v)])), sla_days: Object.fromEntries(Object.entries(d.sla_days).map(([k, v]) => [k, Number(v)])) };
      const r = await api("/risk/config", { method: "PUT", body });
      const text = `Saved version ${r.version}; ${r.rescored_findings} findings rescored.`;
      setMsg({ ok: true, text }); toast.success(text); setDraft(null); reload();
    } catch (e) { setMsg({ ok: false, text: e.message }); }
  };
  const labels = { w1: ["w1", "P · exploit likelihood"], w2: ["w2", "S · severity"], w3: ["w3", "A · asset criticality"], w4: ["w4", "E · exposure"], w5: ["w5", "T · threat intel"], w6: ["w6", "C · controls (subtracted)"] };
  const ok = Math.abs(sum - 1) <= 1e-6;
  return (
    <Section title={`Risk scoring configuration (active v${data.active.version})`} icon="sliders" subtitle="Weights and SLA deadlines; every change creates a new version and rescores open findings">
      <p className="mb-5 rounded-lg bg-surface-2 p-3 font-mono text-xs text-ink-muted num">{data.formula}</p>
      <div className="grid gap-8 md:grid-cols-2">
        <div className="space-y-3">
          <h3 className="eyebrow">Weights</h3>
          {Object.keys(labels).map((k) => (
            <div key={k} className="flex items-center gap-3"><label className="flex-1 text-sm" htmlFor={`w-${k}`}><span className="font-mono text-xs text-ink-faint">{labels[k][0]}</span> · {labels[k][1]}</label>
              <input id={`w-${k}`} className="input w-24 text-right num" type="number" step="0.01" min={0} max={1} disabled={!can("config:write")} value={d.weights[k]} onChange={(e) => setDraft({ ...d, weights: { ...d.weights, [k]: e.target.value } })} /></div>))}
          <p className={`flex items-center gap-1.5 text-xs ${ok ? "text-success-ink" : "text-danger-ink"}`}><Icon name={ok ? "checkCircle" : "alertCircle"} size={13} />w1…w5 sum = {sum.toFixed(2)} (must be 1.00)</p>
        </div>
        <div className="space-y-3">
          <h3 className="eyebrow">SLA deadlines</h3>
          {Object.keys(d.sla_days).map((k) => (
            <div key={k} className="flex items-center gap-3"><label className="flex flex-1 items-center gap-2 text-sm" htmlFor={`sla-${k}`}><span className="sev" data-band={k}>{k}</span>days to fix</label>
              <input id={`sla-${k}`} className="input w-24 text-right num" type="number" min={0.5} step="0.5" disabled={!can("config:write")} value={d.sla_days[k]} onChange={(e) => setDraft({ ...d, sla_days: { ...d.sla_days, [k]: e.target.value } })} /></div>))}
          <ul className="mt-3 space-y-1.5 text-xs text-ink-muted">{data.overrides.map((o) => <li key={o} className="flex gap-2"><Icon name="info" size={13} className="mt-0.5 shrink-0 text-ink-faint" />{o}</li>)}</ul>
        </div>
      </div>
      {can("config:write") && <div className="mt-6 flex flex-wrap gap-2 border-t border-line pt-4"><button className="btn-primary" disabled={!draft} onClick={save}>Save new version & rescore</button><button className="btn" onClick={() => setDraft({ ...data.defaults })}>Load synopsis defaults</button></div>}
      {msg && <div className="mt-3"><Callout tone={msg.ok ? "success" : "danger"} icon={msg.ok ? "checkCircle" : "alertCircle"}>{msg.text}</Callout></div>}
      <h3 className="eyebrow mb-2 mt-6">Version history</h3>
      <div className="table-wrap rounded-lg border border-line"><table><tbody>{data.history.map((h) => <tr key={h.version} className="row"><td className="td text-xs font-medium">v{h.version}{h.is_active && <Pill tone="success" className="ml-2">active</Pill>}</td><td className="td font-mono text-[11px] text-ink-muted">{Object.entries(h.weights).map(([k, v]) => `${k}=${v}`).join("  ")}</td><td className="td text-xs num text-ink-faint">{fmtDateTime(h.created_at)}</td></tr>)}</tbody></table></div>
    </Section>
  );
}

function Anomalies() {
  const { can } = useAuth();
  const { data, reload } = useApi("/anomalies");
  const [res, setRes] = useState(null);
  return (
    <Section flush title="Anomaly detection" icon="activity" subtitle="Isolation Forest on daily per-asset activity" actions={can("anomaly:run") && <button className="btn" onClick={async () => { setRes(await api("/anomalies/run", { method: "POST" })); reload(); }}><Icon name="play" size={14} />Run now</button>}>
      {res && <div className="border-b border-line px-5 py-3"><Callout tone={res.status === "ok" ? "success" : "info"} icon="info">{res.status === "ok" ? `Analysed ${res.points} asset-days; ${res.alerts_created} new alert(s).` : `Not enough history yet (${res.points} asset-days, ${res.active_points} with activity) – the detector needs ≥ 30 points and ≥ 3 active days.`}</Callout></div>}
      {data && (data.items.length ? <div className="table-wrap"><table><thead><tr>{["Day", "Asset", "Score", "Signal", ""].map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody>{data.items.map((a) => <tr key={a.id} className="row"><td className="td text-xs num">{a.day.slice(0, 10)}</td><td className="td font-medium">{a.asset_name}</td><td className="td num text-xs">{a.score}</td><td className="td text-xs text-ink-muted">{a.message}</td>
          <td className="td text-right">{a.acknowledged ? <Pill>acknowledged</Pill> : can("anomaly:run") && <button className="btn btn-sm" onClick={async () => { await api(`/anomalies/${a.id}/ack`, { method: "POST" }); reload(); }}>Acknowledge</button>}</td></tr>)}</tbody></table></div>
        : <div className="p-5"><Empty compact icon="activity" title="No anomaly alerts" /></div>)}
    </Section>
  );
}

function System() {
  const info = useApi("/system/info");
  const del = useApi("/notifications/deliveries?size=20");
  return (
    <div className="space-y-4">
      <Section title="System" icon="cpu">{info.data ? <KV items={Object.entries(info.data).map(([k, v]) => [titleCase(k), typeof v === "object" ? <span className="font-mono text-xs">{JSON.stringify(v)}</span> : String(v)])} /> : <Loading />}
        <p className="mt-4 flex items-center gap-1.5 text-xs text-ink-faint"><Icon name="lock" size={13} />Secrets (SMTP, Slack, Jira, NVD key) are configured only through environment variables on the server.</p></Section>
      <Section flush title="Outbound notification deliveries" icon="external">{del.data && (del.data.items.length ?
        <div className="table-wrap"><table><tbody>{del.data.items.map((n) => <tr key={n.id} className="row"><td className="td text-xs font-medium">{n.channel}</td><td className="td text-xs">{n.subject}</td><td className="td"><Status value={n.status} /></td><td className="td text-xs text-ink-faint">{n.error}</td><td className="td text-xs num text-ink-muted">{fmtDateTime(n.at)}</td></tr>)}</tbody></table></div>
        : <div className="p-5"><Empty compact icon="external" title="No e-mail/Slack deliveries yet" /></div>)}</Section>
    </div>
  );
}

export default function Admin() {
  const { can } = useAuth();
  const { pathname } = useLocation();
  const tabs = [["users", "Users & roles", "users:read", "users"], ["api-keys", "API keys", "users:write", "key"], ["audit", "Audit log", "audit:read", "audit"],
    ["risk", "Risk configuration", "dashboard:read", "sliders"], ["anomalies", "Anomalies", "anomaly:read", "activity"], ["system", "System", "config:read", "cpu"]].filter((t) => can(t[2]));
  const section = pathname.includes("/admin/audit") ? ["Audit logs", "Reporting", "audit"] : pathname.includes("/admin/users") ? ["User management", "Administration", "users"] : ["Settings", "Administration", "settings"];
  return (
    <div>
      <PageHeader title={section[0]} eyebrow={section[1]} icon={section[2]} subtitle={{ audit: "Hash-chained, tamper-evident record of every security-relevant action", users: "Accounts, roles and API keys" }[section[2]] || "Risk scoring, anomaly detection and platform settings"} />
      <Tabs label="Administration sections" items={tabs.map(([to, label, , icon]) => ({ to, label, icon }))} />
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
