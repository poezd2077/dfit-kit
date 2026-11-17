import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from './api';

interface Toast { show: (message: string, isError?: boolean) => void; error: (e: unknown) => void }
const Ctx = createContext<Toast>({ show: () => {}, error: () => {} });
export const useToast = () => useContext(Ctx);

export function ToastProvider({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const [state, setState] = useState<{ text: string; err: boolean; on: boolean }>({ text: '', err: false, on: false });
  const timer = useRef<number | undefined>(undefined);
  const show = useCallback((text: string, err = false) => {
    setState({ text, err, on: true });
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setState((s) => ({ ...s, on: false })), 3500);
  }, []);
  const error = useCallback((e: unknown) => {
    const net = e instanceof ApiError && e.code === 'network';
    show(net ? t('common.coreUnreachable') : e instanceof Error ? e.message : String(e), true);
  }, [show, t]);
  return (
    <Ctx.Provider value={{ show, error }}>
      {children}
      <div id="toast" role="status" aria-live="polite" className={(state.on ? 'show' : '') + (state.err ? ' err' : '')}>
        {state.text}
      </div>
    </Ctx.Provider>
  );
}
