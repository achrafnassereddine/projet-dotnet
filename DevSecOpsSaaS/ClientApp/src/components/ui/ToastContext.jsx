import { createContext, useCallback, useContext, useMemo, useRef, useState } from 'react';
import { AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';

const ToastContext = createContext(null);

const NOOP_TOAST = {
  push: () => {},
  success: () => {},
  error: () => {},
  info: () => {},
  dismiss: () => {},
};

export function ToastProvider({ children }) {
  const [toasts, setToasts] = useState([]);
  const timersRef = useRef(new Map());
  const nextIdRef = useRef(1);

  const dismiss = useCallback((id) => {
    const timer = timersRef.current.get(id);
    if (timer) {
      clearTimeout(timer);
      timersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const push = useCallback(
    (message, variant = 'info', duration = 4200) => {
      const id = nextIdRef.current++;
      setToasts((prev) => [...prev.slice(-4), { id, message: String(message), variant, duration }]);
      if (duration > 0) {
        const timer = setTimeout(() => dismiss(id), duration);
        timersRef.current.set(id, timer);
      }
      return id;
    },
    [dismiss]
  );

  const api = useMemo(
    () => ({
      push,
      dismiss,
      success: (msg, ms) => push(msg, 'success', ms ?? 4000),
      error: (msg, ms) => push(msg, 'error', ms ?? 6000),
      info: (msg, ms) => push(msg, 'info', ms ?? 4000),
    }),
    [push, dismiss]
  );

  function pauseTimer(id) {
    const timer = timersRef.current.get(id);
    if (timer) {
      clearTimeout(timer);
      timersRef.current.delete(id);
    }
  }

  function resumeTimer(toast) {
    if (toast.duration <= 0 || timersRef.current.has(toast.id)) return;
    const timer = setTimeout(() => dismiss(toast.id), 2500);
    timersRef.current.set(toast.id, timer);
  }

  return (
    <ToastContext.Provider value={api}>
      {children}
      <div className="ui-toast-stack" aria-label="Notifications">
        {toasts.map((t) => {
          const Icon =
            t.variant === 'success' ? CheckCircle2 : t.variant === 'error' ? AlertTriangle : Info;
          return (
            <div
              key={t.id}
              role={t.variant === 'error' ? 'alert' : 'status'}
              aria-live={t.variant === 'error' ? 'assertive' : 'polite'}
              className={`ui-toast ui-toast-${t.variant}`}
              onMouseEnter={() => pauseTimer(t.id)}
              onMouseLeave={() => resumeTimer(t)}
            >
              <Icon size={16} aria-hidden="true" className="ui-toast-icon" />
              <span className="ui-toast-msg">{t.message}</span>
              <button
                type="button"
                className="ui-toast-close"
                aria-label="Fermer la notification"
                onClick={() => dismiss(t.id)}
              >
                <X size={14} />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast() {
  return useContext(ToastContext) || NOOP_TOAST;
}