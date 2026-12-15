// Self-service: change password, set up / disable TOTP multi-factor authentication.
import QRCode from "qrcode";
import { useEffect, useState } from "react";
import { ErrorBox, KV, Loading, PageHeader, Pill, Section } from "../components/ui";
import { useToast } from "../lib/toast";
import { api } from "../lib/api";
import { useApi } from "../lib/hooks";
import { fmtDateTime } from "../lib/format";

function PasswordForm() {
  const [f, setF] = useState({ current_password: "", new_password: "", confirm: "" });
  const [msg, setMsg] = useState(null);
  const [err, setErr] = useState(null);
  const toast = useToast();
  const submit = async (e) => {
    e.preventDefault(); setMsg(null); setErr(null);
    if (f.new_password !== f.confirm) { setErr(new Error("The new passwords do not match.")); return; }
    try {
      await api("/auth/password", { method: "POST", body: { current_password: f.current_password, new_password: f.new_password } });
      setMsg("Password changed."); toast.success("Password changed."); setF({ current_password: "", new_password: "", confirm: "" });
    } catch (x) { setErr(x); }
  };
  const field = (k, label, ac) => (
    <div><label className="label" htmlFor={k}>{label}</label>
      <input id={k} type="password" className="input" autoComplete={ac} value={f[k]} onChange={(e) => setF({ ...f, [k]: e.target.value })} required /></div>
  );
  return (
    <form onSubmit={submit} className="max-w-sm space-y-3" aria-label="Change password">
      {field("current_password", "Current password", "current-password")}
      {field("new_password", "New password", "new-password")}
      {field("confirm", "Repeat new password", "new-password")}
      <p className="text-xs text-ink-faint">At least 10 characters, using at least 3 of: lowercase, uppercase, digit, symbol.</p>
      <ErrorBox error={err} />
      {msg && <p className="text-sm text-success-ink" role="status">{msg}</p>}
      <button className="btn-primary">Change password</button>
    </form>
  );
}

function MfaPanel({ enabled, onChange }) {
  const [setup, setSetup] = useState(null);
  const [qr, setQr] = useState(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState(null);
  useEffect(() => {
    if (setup?.otpauth_uri) QRCode.toDataURL(setup.otpauth_uri, { margin: 1, width: 180 }).then(setQr).catch(() => setQr(null));
  }, [setup]);
  const call = async (path, body) => {
    setErr(null);
    try { return await api(path, { method: "POST", body }); } catch (x) { setErr(x); return null; }
  };
  if (enabled) {
    return (
      <form className="max-w-sm space-y-3" onSubmit={async (e) => { e.preventDefault(); if (await call("/auth/mfa/disable", { code })) { setCode(""); onChange(); } }}>
        <p className="text-sm">MFA is <b>enabled</b>. Every sign-in asks for a code from your authenticator app.</p>
        <div><label className="label" htmlFor="code-off">Current code (to disable MFA)</label>
          <input id="code-off" className="input" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required /></div>
        <ErrorBox error={err} />
        <button className="btn">Disable MFA</button>
      </form>
    );
  }
  return (
    <div className="max-w-lg space-y-3">
      <p className="text-sm">MFA is <b>not enabled</b>. With MFA on, a stolen password alone cannot be used to sign in.</p>
      {!setup ? <button className="btn-primary" onClick={async () => setSetup(await call("/auth/mfa/setup"))}>Set up MFA</button> : (
        <form className="space-y-3" onSubmit={async (e) => { e.preventDefault(); if (await call("/auth/mfa/enable", { code })) { setSetup(null); setCode(""); onChange(); } }}>
          <p className="text-sm">1. Scan this code with an authenticator app (or enter the key manually).</p>
          {qr && <img src={qr} alt="QR code for the authenticator app" className="h-44 w-44 rounded-lg border border-line bg-white p-1" />}
          <p className="text-xs text-ink-faint">Key: <code className="select-all rounded bg-surface-3 px-1 font-mono text-ink">{setup.secret}</code></p>
          <div><label className="label" htmlFor="code-on">2. Enter the 6-digit code shown by the app</label>
            <input id="code-on" className="input max-w-[12rem]" inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required /></div>
          <ErrorBox error={err} />
          <button className="btn-primary">Enable MFA</button>
        </form>
      )}
      {!setup && <ErrorBox error={err} />}
    </div>
  );
}

export default function Account() {
  const { data: me, error, loading, reload } = useApi("/auth/me");
  return (
    <div>
      <PageHeader title="My account" icon="user" subtitle="Profile, password and multi-factor authentication" />
      <ErrorBox error={error} onRetry={reload} />
      {loading && !me ? <div className="card"><Loading /></div> : me && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Section title="Profile" icon="user">
            <KV items={[["Name", me.full_name || "–"], ["E-mail", me.email], ["Role", <Pill tone="accent" icon="shield">{me.role}</Pill>], ["Team", me.team || "–"],
              ["Last sign-in", me.last_login ? fmtDateTime(me.last_login) : "–"]]} />
          </Section>
          <Section title="Multi-factor authentication (TOTP)" icon="shieldCheck"><MfaPanel enabled={me.mfa_enabled} onChange={reload} /></Section>
          <Section title="Change password" icon="key"><PasswordForm /></Section>
        </div>
      )}
    </div>
  );
}
