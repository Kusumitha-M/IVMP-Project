import { createContext, useContext, useEffect, useState } from "react";
import { api, getTokens, onAuthChange, setTokens } from "./api";

const AuthCtx = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(getTokens()?.user || null);
  const [perms, setPerms] = useState([]);

  useEffect(() => onAuthChange((t) => setUser(t?.user || null)), []);
  useEffect(() => {
    if (!user) { setPerms([]); return; }
    api("/auth/me").then((me) => setPerms(me.permissions || [])).catch(() => {});
  }, [user]);

  const login = async (email, password, totp) => {
    const t = await api("/auth/login", { method: "POST", body: { email, password, totp: totp || undefined } });
    setTokens(t);
    return t.user;
  };
  const logout = () => setTokens(null);
  const can = (p) => perms.includes("*") || perms.includes(p);
  return <AuthCtx.Provider value={{ user, login, logout, can, perms }}>{children}</AuthCtx.Provider>;
}

export const useAuth = () => useContext(AuthCtx);
