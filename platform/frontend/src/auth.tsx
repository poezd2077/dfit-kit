import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, post, setSignedIn, setUnauthorizedHandler } from './api';
import { useToast } from './toast';
import type { User } from './types';

interface Auth {
  user: User | null;
  ready: boolean;
  login: (username: string, password: string, code?: string, remember?: boolean) => Promise<void>;
  refresh: () => Promise<void>;
  register: (username: string, email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}
const Ctx = createContext<Auth | null>(null);
export function useAuth(): Auth {
  const v = useContext(Ctx);
  if (!v) throw new Error('useAuth вне AuthProvider');
  return v;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);
  const qc = useQueryClient();
  const toast = useToast();
  const { t } = useTranslation();

  const drop = useCallback(() => {
    setSignedIn(false);
    setUser(null);
    qc.clear();
  }, [qc]);

  // Сессия истекла посреди работы: выходим и говорим об этом.
  useEffect(() => {
    setUnauthorizedHandler(() => { drop(); toast.show(t('common.sessionExpired'), true); });
  }, [drop, toast, t]);

  // При открытии страницы восстанавливаем вход по куке (если она есть и сессия жива).
  useEffect(() => {
    get<{ user: User }>('/me')
      .then((r) => { setSignedIn(true); setUser(r.user); })
      .catch(() => setSignedIn(false))
      .finally(() => setReady(true));
  }, []);

  // Сервер проверяет права при каждом запросе; интерфейс обновляет меню и сбрасывает старые данные.
  useEffect(() => {
    if (!user) return;
    let active = true;
    const sync = async () => {
      try {
        const next = (await get<{ user: User }>('/me')).user;
        if (active && (next.role !== user.role || next.permissions_revision !== user.permissions_revision)) {
          qc.clear(); setUser(next);
        }
      } catch { /* Ошибка входа обрабатывается клиентом API. */ }
    };
    const timer = window.setInterval(() => void sync(), 30000);
    const focus = () => { void sync(); };
    window.addEventListener('focus', focus);
    return () => { active = false; window.clearInterval(timer); window.removeEventListener('focus', focus); };
  }, [user, qc]);

  const login = useCallback(async (username: string, password: string, code?: string, remember = true) => {
    await post('/auth/login', { username, password, code: code ?? '', remember });
    const me = await get<{ user: User }>('/me');
    setSignedIn(true);
    qc.clear();
    setUser(me.user);
  }, [qc]);

  const register = useCallback(async (username: string, email: string, password: string) => {
    await post('/auth/register', { username, email, password });
    await login(username, password);
  }, [login]);

  const logout = useCallback(async () => {
    try { await post('/auth/logout'); } catch { /* выходим в любом случае */ }
    drop();
  }, [drop]);

  const refresh = useCallback(async () => { setUser((await get<{ user: User }>('/me')).user); }, []);

  return <Ctx.Provider value={{ user, ready, login, register, logout, refresh }}>{children}</Ctx.Provider>;
}
