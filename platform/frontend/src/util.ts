import type { GraphData, IndicatorType, Role } from './types';

export const INDICATOR_TYPES: IndicatorType[] = ['phone', 'domain', 'url', 'email', 'username', 'name', 'card', 'iban', 'bitcoin', 'ethereum', 'tron', 'other'];
export const FINANCIAL_TYPES: IndicatorType[] = ['card', 'iban', 'bitcoin', 'ethereum', 'tron'];
export const TYPE_COLORS: Record<IndicatorType, string> = {
  phone: '#3fd69b', domain: '#8fb4ff', url: '#c69bff', email: '#f0b24a', username: '#5fd0e0', name: '#f08a9a', card: '#f9d84a', iban: '#8fdf8a', bitcoin: '#ff9c52', ethereum: '#a999ff', tron: '#ff655e', other: '#9a9aa2',
};

export const incidentPath = (id: number) => `/incidents/${id}`;
export const indicatorPath = (type: string, value: string) => `/indicator/${type}/${encodeURIComponent(value)}`;
export const indicatorNodeId = (type: string, value: string) => `x:${type}:${value}`;
export const incidentNodeId = (id: number | string) => `i:${id}`;

export const isStaff = (role?: Role) => role === 'admin' || role === 'investigator';
export const isAdmin = (role?: Role) => role === 'admin';

/** Часть графа вокруг узла: соседи на `depth` шагов. */
export function around(data: GraphData, startId: string, depth: number): GraphData {
  const next = new Map<string, string[]>();
  const link = (a: string, b: string) => {
    const list = next.get(a);
    if (list) list.push(b); else next.set(a, [b]);
  };
  for (const e of data.edges) { link(e.source, e.target); link(e.target, e.source); }
  const seen = new Set<string>([startId]);
  let front = [startId];
  for (let d = 0; d < depth; d++) {
    const nf: string[] = [];
    for (const id of front) for (const o of next.get(id) ?? []) if (!seen.has(o)) { seen.add(o); nf.push(o); }
    front = nf;
  }
  return {
    nodes: data.nodes.filter((n) => seen.has(n.id)),
    edges: data.edges.filter((e) => seen.has(e.source) && seen.has(e.target)),
  };
}

export const percent = (confidence: number) => Math.round(confidence * 100);

export const networkPath = (id: number) => `/networks/${id}`;

/** Цвет сети: один и тот же номер всегда даёт один и тот же цвет. */
const NETWORK_PALETTE = ['#8fb4ff', '#3fd69b', '#f0b24a', '#c69bff', '#ff8a80', '#5fd4e0', '#e6d86a', '#f29bd0', '#9ad36a', '#ffa860', '#7fa0ff', '#d0a070'];
export const networkColor = (id: number) => NETWORK_PALETTE[Math.abs(id * 7 + (id >> 3)) % NETWORK_PALETTE.length];
