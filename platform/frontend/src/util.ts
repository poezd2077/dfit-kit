import type { GraphData, IndicatorType, Role } from './types';

export const INDICATOR_TYPES: IndicatorType[] = ['phone', 'domain', 'url', 'email', 'other'];
export const TYPE_COLORS: Record<IndicatorType, string> = {
  phone: '#3fd69b', domain: '#8fb4ff', url: '#c69bff', email: '#f0b24a', other: '#9a9aa2',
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
