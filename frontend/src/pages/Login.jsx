import { useState } from "react";
import { useAuth } from "../lib/auth";

export default function Login() {
  const { login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needMfa, setNeedMfa] = useState(false);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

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
    <div className="flex min-h-screen items-center justify-center bg-plane p-4">
      <form onSubmit={submit} className="card w-full max-w-sm space-y-4" aria-label="Sign in">
        <div className="flex items-center gap-2">
          <img src="/favicon.svg" alt="" className="h-8 w-8" />
          <div><h1 className="font-semibold">Intelligent Vulnerability Management</h1><p className="text-xs text-ink-muted">Sign in to continue</p></div>
        </div>
        <div><label className="label" htmlFor="email">Email</label>
          <input id="email" className="input" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required /></div>
        <div><label className="label" htmlFor="password">Password</label>
          <input id="password" className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></div>
        {needMfa && (
          <div><label className="label" htmlFor="totp">Authenticator code</label>
            <input id="totp" className="input" inputMode="numeric" autoComplete="one-time-code" value={totp} onChange={(e) => setTotp(e.target.value)} required autoFocus /></div>
        )}
        {error && <div className="rounded-md bg-red-50 p-2 text-sm text-red-900" role="alert">{error}</div>}
        <button className="btn-primary w-full justify-center" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
      </form>
    </div>
  );
}
