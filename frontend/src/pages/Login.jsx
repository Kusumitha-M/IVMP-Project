import { useState } from "react";
import Icon from "../components/icons";
import { Logo, ThemeSwitch } from "../components/Layout";
import { useAuth } from "../lib/auth";

const FEATURES = [
  ["radar", "Unified scanning", "Trivy, Nmap, ZAP, OpenVAS, Nessus and SBOM imports in one prioritised view."],
  ["brain", "ML exploit prediction", "Calibrated likelihood of exploitation, explained feature by feature with SHAP."],
  ["target", "Contextual risk", "Severity × exploitability × asset criticality × exposure – ranked Fix-First."],
  ["shieldCheck", "Verified remediation", "Human-approved fixes, closed only when a rescan confirms them."],
];

export default function Login() {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needMfa, setNeedMfa] = useState(false);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const [show, setShow] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      await login(email, password, totp);
    } catch (err) {
      if (err.headers?.get?.("X-MFA-Required")) { setNeedMfa(true); setError(null); }
      else setError(err.message);
    } finally { setBusy(false); }
  };
  return (
    <div className="grid min-h-screen lg:grid-cols-[1.05fr_1fr]">
      <aside className="relative hidden overflow-hidden bg-[#060a14] p-12 text-white lg:flex lg:flex-col">
        <div className="pointer-events-none absolute inset-0" style={{ background: "radial-gradient(700px 420px at 15% 10%, rgba(59,130,246,.35), transparent 60%), radial-gradient(600px 400px at 90% 90%, rgba(124,58,237,.28), transparent 60%)" }} />
        <div className="pointer-events-none absolute inset-0 opacity-[.07]" style={{ backgroundImage: "linear-gradient(rgba(255,255,255,.6) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,.6) 1px, transparent 1px)", backgroundSize: "44px 44px" }} />
        <div className="relative flex items-center gap-3">
          <img src="/favicon.svg" alt="" className="h-10 w-10 rounded-xl shadow-[0_0_30px_rgba(59,130,246,.5)]" />
          <div><div className="text-lg font-semibold">IVMP</div><div className="text-xs text-slate-400">Intelligent Vulnerability Management Platform</div></div>
        </div>
        <div className="relative mt-auto max-w-lg">
          <div className="mb-4 inline-flex items-center gap-2 rounded-full border border-white/15 bg-white/5 px-3 py-1 text-xs text-slate-300"><Icon name="sparkles" size={13} />Machine-learning threat analysis</div>
          <h2 className="text-4xl font-semibold leading-tight tracking-tight">Know which vulnerabilities attackers will use <span className="bg-gradient-to-r from-[#60a5fa] to-[#a78bfa] bg-clip-text text-transparent">before they do.</span></h2>
          <p className="mt-4 text-[15px] leading-relaxed text-slate-400">Prioritise by real-world exploitability and business context, then track every fix through approval and rescan verification.</p>
          <ul className="mt-10 grid gap-5 sm:grid-cols-2">
            {FEATURES.map(([icon, title, text]) => (
              <li key={title} className="flex gap-3">
                <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-white/10 bg-white/5 text-[#93c5fd]"><Icon name={icon} size={18} /></span>
                <div><div className="text-sm font-semibold">{title}</div><div className="mt-0.5 text-xs leading-relaxed text-slate-400">{text}</div></div>
              </li>
            ))}
          </ul>
        </div>
        <div className="relative mt-12 text-xs text-slate-500">Recommendation-only · human approval required · scan only systems you are authorised to test</div>
      </aside>

      <main className="relative flex items-center justify-center p-6">
        <div className="absolute right-5 top-5"><ThemeSwitch /></div>
        <form onSubmit={submit} className="w-full max-w-sm animate-fade-up" aria-label="Sign in">
          <div className="mb-8 lg:hidden"><Logo /></div>
          <h1 className="text-2xl font-semibold tracking-tight">Welcome back</h1>
          <p className="mt-1 text-sm text-ink-muted">Sign in to your security workspace.</p>
          <div className="mt-8 space-y-4">
            <div><label className="label" htmlFor="email">Email</label>
              <div className="relative"><Icon name="user" size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
                <input id="email" className="input h-11 pl-9" type="email" autoComplete="username" placeholder="you@company.com" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus /></div></div>
            <div><label className="label" htmlFor="password">Password</label>
              <div className="relative"><Icon name="lock" size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-faint" />
                <input id="password" className="input h-11 pl-9 pr-10" type={show ? "text" : "password"} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
                <button type="button" className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-ink-faint hover:text-ink" onClick={() => setShow(!show)} aria-label={show ? "Hide password" : "Show password"}><Icon name="eye" size={16} /></button></div></div>
            {needMfa && (
              <div className="animate-fade-up"><label className="label" htmlFor="totp">Authenticator code</label>
                <input id="totp" className="input h-11 text-center font-mono text-lg tracking-[0.4em]" inputMode="numeric" autoComplete="one-time-code" value={totp} onChange={(e) => setTotp(e.target.value)} required autoFocus />
                <p className="mt-1.5 text-xs text-ink-faint">Multi-factor authentication is enabled for this account.</p></div>
            )}
            {error && <div className="callout tone-danger" role="alert"><Icon name="alertCircle" size={18} className="mt-0.5" /><span>{error}</span></div>}
            <button className="btn-primary h-11 w-full text-[15px]" disabled={busy}>{busy ? <><Icon name="refresh" size={16} className="animate-spin" />Signing in…</> : "Sign in"}</button>
          </div>
          <p className="mt-8 flex items-center justify-center gap-1.5 text-xs text-ink-faint"><Icon name="lock" size={12} />Sessions use short-lived tokens; every action is written to a tamper-evident audit log.</p>
        </form>
      </main>
    </div>
  );
}
