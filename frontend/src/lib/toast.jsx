// Toast notifications: useToast().success("Saved") / .error(err) / .info("…"). Announced politely to screen readers.
import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";
import Icon from "../components/icons";

const ToastCtx = createContext(null);
const TONES = {
  success: { icon: "checkCircle", cls: "tone-success" },
  error: { icon: "alertCircle", cls: "tone-danger" },
  info: { icon: "info", cls: "tone-accent" },
};

export function ToastProvider({ children }) {
  const [items, setItems] = useState([]);
  const seq = useRef(0);
  const dismiss = useCallback((id) => setItems((xs) => xs.filter((x) => x.id !== id)), []);
  const push = useCallback((tone, message, title) => {
    const id = ++seq.current;
    const text = message instanceof Error ? message.message : String(message);
    setItems((xs) => [...xs.slice(-3), { id, tone, text, title }]);
    window.setTimeout(() => dismiss(id), tone === "error" ? 7000 : 4500);
  }, [dismiss]);
  const api = useMemo(() => ({
    success: (m, t) => push("success", m, t), error: (m, t) => push("error", m, t), info: (m, t) => push("info", m, t),
  }), [push]);
  return (
    <ToastCtx.Provider value={api}>
      {children}
      <div className="pointer-events-none fixed bottom-4 right-4 z-[70] flex w-[min(380px,calc(100vw-2rem))] flex-col gap-2" role="status" aria-live="polite">
        {items.map((t) => (
          <div key={t.id} className={`${TONES[t.tone].cls} pointer-events-auto flex animate-toast-in items-start gap-3 rounded-xl border border-line bg-surface p-3.5 shadow-pop`}>
            <span className="mt-0.5 text-[rgb(var(--ci))]"><Icon name={TONES[t.tone].icon} size={18} /></span>
            <div className="min-w-0 flex-1 text-sm">
              {t.title && <div className="font-semibold">{t.title}</div>}
              <div className="break-words text-ink-muted">{t.text}</div>
            </div>
            <button className="text-ink-faint hover:text-ink" onClick={() => dismiss(t.id)} aria-label="Dismiss notification"><Icon name="x" size={16} /></button>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

const noop = () => {};
export const useToast = () => useContext(ToastCtx) || { success: noop, error: noop, info: noop };
