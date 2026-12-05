// Thin fetch wrapper: bearer token in memory + sessionStorage, automatic refresh on 401, JSON errors surfaced.
const BASE = "/api/v1";
let tokens = JSON.parse(sessionStorage.getItem("ivmp_tokens") || "null");
const listeners = new Set();

export function setTokens(t) {
  tokens = t;
  if (t) sessionStorage.setItem("ivmp_tokens", JSON.stringify(t));
  else sessionStorage.removeItem("ivmp_tokens");
  listeners.forEach((fn) => fn(t));
}
export const getTokens = () => tokens;
export const onAuthChange = (fn) => (listeners.add(fn), () => listeners.delete(fn));

export class ApiError extends Error {
  constructor(status, detail, headers) {
    super(typeof detail === "string" ? detail : JSON.stringify(detail));
    this.status = status;
    this.headers = headers;
  }
}

async function refresh() {
  if (!tokens?.refresh_token) return false;
  const r = await fetch(`${BASE}/auth/refresh`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: tokens.refresh_token }),
  });
  if (!r.ok) return false;
  const t = await r.json();
  setTokens({ ...tokens, ...t });
  return true;
}

export async function api(path, { method = "GET", body, form, raw, retry = true } = {}) {
  const headers = {};
  if (tokens?.access_token) headers.Authorization = `Bearer ${tokens.access_token}`;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) { headers["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
  const r = await fetch(`${BASE}${path}`, { method, headers, body: payload });
  if (r.status === 401 && retry && tokens?.refresh_token && !path.startsWith("/auth/")) {
    if (await refresh()) return api(path, { method, body, form, raw, retry: false });
    setTokens(null);
  }
  if (!r.ok) {
    let detail = r.statusText;
    try { detail = (await r.json()).detail ?? detail; } catch { /* non-JSON */ }
    if (Array.isArray(detail)) detail = detail.map((d) => `${(d.loc || []).slice(-1)[0]}: ${d.msg}`).join("; ");
    throw new ApiError(r.status, detail, r.headers);
  }
  if (raw) return r;
  const ct = r.headers.get("content-type") || "";
  return ct.includes("application/json") ? r.json() : r.text();
}

export async function download(path, filename) {
  const r = await api(path, { raw: true });
  const blob = await r.blob();
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement("a"), { href: url, download: filename });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function blobUrl(path) {
  const r = await api(path, { raw: true });
  return URL.createObjectURL(await r.blob());
}

export const qs = (o) => {
  const p = new URLSearchParams();
  Object.entries(o).forEach(([k, v]) => { if (v !== undefined && v !== null && v !== "") p.set(k, v); });
  const s = p.toString();
  return s ? `?${s}` : "";
};
