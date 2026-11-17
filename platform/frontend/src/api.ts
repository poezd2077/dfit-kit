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
export const put = <T,>(path: string, body: unknown) => api<T>('PUT', path, body);
export const del = <T,>(path: string) => api<T>('DELETE', path);

/** Отправка сырого текста (CSV). */
export async function postText<T>(path: string, text: string, contentType: string): Promise<T> {
  const token = getToken();
  let res: Response;
  let data: { success?: boolean; error?: { code: string; message: string } };
  try {
    res = await fetch(BASE + path, {
      method: 'POST',
      headers: { 'Content-Type': contentType, ...(token ? { Authorization: 'Bearer ' + token } : {}) },
      body: text,
    });
    data = await res.json();
  } catch {
    throw new ApiError('core_unreachable', 0, 'network');
  }
  if (!data.success) throw new ApiError(data.error?.message ?? 'Ошибка ' + res.status, res.status, data.error?.code ?? 'error');
  return data as T;
}

/** Скачивание файла (PDF, CSV): запрос идёт с токеном, поэтому простой ссылкой не обойтись. */
export async function download(path: string, filename: string): Promise<void> {
  const token = getToken();
  let res: Response;
  try {
    res = await fetch(BASE + path, { headers: token ? { Authorization: 'Bearer ' + token } : {} });
  } catch {
    throw new ApiError('core_unreachable', 0, 'network');
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new ApiError(data.error?.message ?? 'Ошибка ' + res.status, res.status, data.error?.code ?? 'error');
  }
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
