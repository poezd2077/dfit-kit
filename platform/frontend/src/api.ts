// Клиент API ядра: токен в заголовке, единый разбор ошибок.
const BASE = '/api/v1';
const KEY = 'tip_token';

export class ApiError extends Error {
  constructor(message: string, public status: number, public code: string) {
    super(message);
  }
}

export const getToken = () => sessionStorage.getItem(KEY);
export const setToken = (t: string | null) => (t ? sessionStorage.setItem(KEY, t) : sessionStorage.removeItem(KEY));

let onUnauthorized: () => void = () => {};
/** Что делать, если ядро ответило 401 на запрос вошедшего пользователя (сессия истекла). */
export const setUnauthorizedHandler = (fn: () => void) => { onUnauthorized = fn; };

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers.Authorization = 'Bearer ' + token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res: Response;
  let data: { success?: boolean; error?: { code: string; message: string } };
  try {
    res = await fetch(BASE + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
    data = await res.json();
  } catch {
    throw new ApiError('core_unreachable', 0, 'network');
  }
  if (!data.success) {
    if (res.status === 401 && token && !path.startsWith('/auth/')) onUnauthorized();
    throw new ApiError(data.error?.message ?? 'Ошибка ' + res.status, res.status, data.error?.code ?? 'error');
  }
  return data as T;
}

export const get = <T,>(path: string) => api<T>('GET', path);
export const post = <T,>(path: string, body?: unknown) => api<T>('POST', path, body ?? {});
export const patch = <T,>(path: string, body: unknown) => api<T>('PATCH', path, body);
export const del = <T,>(path: string) => api<T>('DELETE', path);
