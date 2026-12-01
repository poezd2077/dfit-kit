// Обзор больших графов: только настоящие узлы и связи, без вымышленных агрегатов.
import type { GraphData } from './types';
export const LARGE_GRAPH_NODES = 900;
export function graphOverview(data: GraphData, focus?: string, budget = 500): GraphData {
  if (data.nodes.length <= LARGE_GRAPH_NODES) return data;
  const byId = new Map(data.nodes.map((n) => [n.id, n]));
  const degree = new Map<string, number>();
  const adjacent = new Map<string, Set<string>>();
  for (const e of data.edges) {
    if (!byId.has(e.source) || !byId.has(e.target)) continue;
    degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
    for (const [a, b] of [[e.source, e.target], [e.target, e.source]]) {
      if (!adjacent.has(a)) adjacent.set(a, new Set());
      adjacent.get(a)!.add(b);
    }
  }
  const mandatory = new Set<string>(focus ? [focus, ...(adjacent.get(focus) ?? [])] : []);
  const bridges = new Set<string>();
  for (const [id, neighbors] of adjacent) {
    if (byId.get(id)?.kind !== 'indicator') continue;
    const nets = new Set([...neighbors].map((n) => byId.get(n)?.network).filter((n) => n != null));
    if (nets.size > 1) { bridges.add(id); for (const n of [...neighbors].sort()) if (mandatory.size < Math.floor(budget / 3)) mandatory.add(n); }
  }
  const groups = new Map<string, string[]>();
  for (const n of data.nodes) {
    if (n.kind !== 'incident') continue;
    const key = n.network != null ? String(n.network) : n.id;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(n.id);
  }
  const score = (id: string) => [...(adjacent.get(id) ?? [])].filter((x) => (degree.get(x) ?? 0) > 1).length;
  const sorted = [...groups.entries()].sort(([a], [b]) => a.localeCompare(b));
  for (const [, ids] of sorted) ids.sort((a, b) => Number(mandatory.has(b)) - Number(mandatory.has(a)) || score(b) - score(a) || a.localeCompare(b));
  const selected = new Set([...mandatory].filter((id) => byId.get(id)?.kind === 'incident'));
  // Поочерёдно берём представителей сетей, чтобы одна крупная сеть не заняла весь экран.
  for (let round = 0; round < 8 && selected.size < budget; round++) {
    for (const [, ids] of sorted) {
      if (selected.size >= budget) break;
      if (ids[round]) selected.add(ids[round]);
    }
  }
  const indicators = new Set([...degree.keys()].filter((id) => (degree.get(id) ?? 0) > 1 || mandatory.has(id))
    .sort((a,b) => Number(mandatory.has(b)) - Number(mandatory.has(a)) || Number(bridges.has(b)) - Number(bridges.has(a)) || (degree.get(b) ?? 0) - (degree.get(a) ?? 0) || a.localeCompare(b)).slice(0, 400));
  for (const id of mandatory) if (byId.get(id)?.kind === 'indicator') indicators.add(id);
  const edges = data.edges.filter((e) => selected.has(e.source) && indicators.has(e.target));
  const keep = new Set([...selected, ...edges.map((e) => e.target)]);
  return { ...data, nodes: data.nodes.filter((n) => keep.has(n.id)), edges };
}
