// Фильтры графа и раскладка «каждая сеть отдельно». Чистые функции без DOM:
// их проверяют тесты (graphLayout.test.ts) и используют оба рисовальщика графа.
import Graph from 'graphology';
import forceAtlas2 from 'graphology-layout-forceatlas2';
import type { GraphData, GraphNode, IncidentStatus, IndicatorType } from './types';

export interface GraphFilter {
  /** Только эта сеть; null — все сети. */
  network: number | null;
  /** Минимальный размер сети в инцидентах; 1 — показывать и одиночные случаи. */
  minSize: number;
  types: IndicatorType[];
  status: 'all' | IncidentStatus;
  /** Скрыть признаки, которые встречаются только в одном инциденте. */
  hideOneOff: boolean;
}

export const DEFAULT_FILTER: GraphFilter = {
  network: null, minSize: 2, types: ['phone', 'domain', 'url', 'email', 'username', 'name', 'other'], status: 'all', hideOneOff: false,
};

/** Размер каждой сети: сколько в ней инцидентов. */
export function networkSizes(data: GraphData): Map<number, number> {
  const sizes = new Map<number, number>();
  for (const n of data.nodes) {
    if (n.kind === 'incident' && n.network != null) sizes.set(n.network, (sizes.get(n.network) ?? 0) + 1);
  }
  return sizes;
}

export function filterGraph(data: GraphData, f: GraphFilter): GraphData {
  const sizes = networkSizes(data);
  const types = new Set(f.types);
  const keepIncident = (n: GraphNode) => {
    if (f.status !== 'all' && n.status !== f.status) return false;
    if (f.network != null) return n.network === f.network;
    const size = n.network != null ? sizes.get(n.network) ?? 1 : 1;
    return size >= f.minSize;
  };
  const byId = new Map(data.nodes.map((n) => [n.id, n]));
  const incidents = new Set(data.nodes.filter((n) => n.kind === 'incident' && keepIncident(n)).map((n) => n.id));
  const edges = data.edges.filter((e) => {
    const ind = byId.get(e.target);
    if (!incidents.has(e.source) || !ind) return false;
    if (!types.has((ind.type ?? 'other') as IndicatorType)) return false;
    return !(f.hideOneOff && (ind.degree ?? 1) <= 1);
  });
  const indicators = new Set(edges.map((e) => e.target));
  return {
    nodes: data.nodes.filter((n) => incidents.has(n.id) || indicators.has(n.id)),
    edges,
    truncated: data.truncated,
    networks_source: data.networks_source,
  };
}

export interface Point { x: number; y: number }
export interface GroupBox {
  key: string;
  /** Номер сети; null — блок одиночных случаев. */
  network: number | null;
  incidents: number;
  x: number; y: number; r: number;
}
export interface SeparateLayout {
  positions: Map<string, Point>;
  groups: GroupBox[];
  /** Группа каждого узла: рёбра между разными группами — мосты между сетями. */
  groupOf: Map<string, string>;
}

const SINGLES = 'singles';

/** К какой группе относится каждый узел. Признак — к сети, где у него больше всего инцидентов. */
export function assignGroups(data: GraphData, includeSmall = false): Map<string, string> {
  const sizes = networkSizes(data);
  const groupOf = new Map<string, string>();
  for (const n of data.nodes) {
    if (n.kind !== 'incident') continue;
    const big = n.network != null && (includeSmall || (sizes.get(n.network) ?? 0) > 1);
    groupOf.set(n.id, big ? 'net:' + n.network : SINGLES);
  }
  const votes = new Map<string, Map<string, number>>();
  for (const e of data.edges) {
    const g = groupOf.get(e.source);
    if (!g) continue;
    const v = votes.get(e.target) ?? new Map<string, number>();
    v.set(g, (v.get(g) ?? 0) + 1);
    votes.set(e.target, v);
  }
  for (const n of data.nodes) {
    if (n.kind === 'incident') continue;
    let best = SINGLES, bestCount = -1;
    for (const [g, c] of votes.get(n.id) ?? []) {
      if (c > bestCount || (c === bestCount && g < best)) { best = g; bestCount = c; }
    }
    groupOf.set(n.id, best);
  }
  return groupOf;
}

/** Раскладка одной группы силовым методом; результат по центру, радиусом `target`. */
function layoutGroup(ids: string[], edges: [string, string][], target: number, fast = false): Map<string, Point> {
  const out = new Map<string, Point>();
  if (ids.length === 1) { out.set(ids[0], { x: 0, y: 0 }); return out; }
  if (fast || ids.length > 160) {
    const links = new Map<string, string[]>();
    for (const [s, t] of edges) { if (!links.has(t)) links.set(t, []); links.get(t)!.push(s); }
    const hubs = ids.filter((id) => !id.startsWith('i:') && (links.get(id)?.length ?? 0) > 1).sort((a,b) => (links.get(b)?.length ?? 0) - (links.get(a)?.length ?? 0) || a.localeCompare(b));
    const incidents = ids.filter((id) => id.startsWith('i:'));
    incidents.forEach((id, i) => {
      const a = i * 2.399963, r = target * (0.35 + 0.5 * Math.sqrt((i + 0.5) / incidents.length));
      out.set(id, { x: Math.cos(a) * r, y: Math.sin(a) * r });
    });
    hubs.forEach((id, i) => {
      const a = i * 2.399963, r = hubs.length === 1 ? 0 : target * 0.25 * Math.sqrt((i + 0.5) / hubs.length);
      out.set(id, { x: Math.cos(a) * r, y: Math.sin(a) * r });
    });
    ids.filter((id) => !out.has(id)).forEach((id, i) => {
      const parent = out.get(links.get(id)?.[0] ?? '');
      const a = i * 2.399963;
      const x = parent ? parent.x + Math.cos(a) * target * 0.09 : Math.cos(a) * target * 0.9;
      const y = parent ? parent.y + Math.sin(a) * target * 0.09 : Math.sin(a) * target * 0.9;
      const scale = Math.min(1, target / Math.max(1, Math.hypot(x, y)));
      out.set(id, { x: x * scale, y: y * scale });
    });
    return out;
  }
  const g = new Graph({ type: 'undirected' });
  ids.forEach((id, i) => {
    const a = i * 2.399963, r = 10 * Math.sqrt(i + 1); // одинаковый старт — одинаковый результат
    g.addNode(id, { x: Math.cos(a) * r, y: Math.sin(a) * r });
  });
  for (const [s, t] of edges) if (!g.hasEdge(s, t)) g.addEdge(s, t);
  const n = ids.length;
  forceAtlas2.assign(g, {
    iterations: n < 60 ? 250 : n < 400 ? 150 : 100,
    settings: { ...forceAtlas2.inferSettings(g), gravity: 1.5, scalingRatio: 6, barnesHutOptimize: n > 300, strongGravityMode: true },
  });
  let cx = 0, cy = 0;
  g.forEachNode((_, a) => { cx += a.x; cy += a.y; });
  cx /= n; cy /= n;
  let far = 0;
  g.forEachNode((_, a) => { far = Math.max(far, Math.hypot(a.x - cx, a.y - cy)); });
  const k = far > 0 ? target / far : 1;
  g.forEachNode((id, a) => out.set(id, { x: (a.x - cx) * k, y: (a.y - cy) * k }));
  return out;
}

/** Каждая сеть раскладывается отдельно и получает свой круг; круги укладываются рядами,
 *  крупные сети первыми. Одиночные случаи собираются в отдельный блок в конце. */
export function separateLayout(data: GraphData, includeSmall = false): SeparateLayout {
  const groupOf = assignGroups(data, includeSmall);
  const members = new Map<string, string[]>();
  for (const n of data.nodes) {
    const g = groupOf.get(n.id) ?? SINGLES;
    if (!members.has(g)) members.set(g, []);
    members.get(g)!.push(n.id);
  }
  const inner = new Map<string, [string, string][]>();
  for (const e of data.edges) {
    const g = groupOf.get(e.source);
    if (g && g === groupOf.get(e.target)) {
      if (!inner.has(g)) inner.set(g, []);
      inner.get(g)!.push([e.source, e.target]);
    }
  }
  const incidentCount = (ids: string[]) => ids.filter((id) => id.startsWith('i:')).length;
  const keys = [...members.keys()].sort((a, b) => {
    if (a === SINGLES) return 1;
    if (b === SINGLES) return -1;
    return members.get(b)!.length - members.get(a)!.length || a.localeCompare(b);
  });

  const placed: { key: string; ids: string[]; local: Map<string, Point>; r: number }[] = keys.map((key) => {
    const ids = members.get(key)!;
    const r = 28 + 24 * Math.sqrt(ids.length);
    return { key, ids, local: layoutGroup(ids, inner.get(key) ?? [], r - 14, data.nodes.length > 900), r };
  });

  // Укладка рядами: ширина ряда — около корня из общей площади, чтобы картина была ближе к квадрату.
  const GAP = 60;
  const area = placed.reduce((s, p) => s + (2 * p.r + GAP) ** 2, 0);
  const rowWidth = Math.max(Math.sqrt(area) * 1.25, ...placed.map((p) => 2 * p.r + GAP));
  const positions = new Map<string, Point>();
  const groups: GroupBox[] = [];
  let x = 0, y = 0, rowHeight = 0;
  for (const p of placed) {
    const d = 2 * p.r + GAP;
    if (x > 0 && x + d > rowWidth) { x = 0; y += rowHeight; rowHeight = 0; }
    const cx = x + d / 2, cy = y + d / 2;
    for (const [id, pt] of p.local) positions.set(id, { x: cx + pt.x, y: cy + pt.y });
    groups.push({
      key: p.key,
      network: p.key === SINGLES ? null : Number(p.key.slice(4)),
      incidents: incidentCount(p.ids),
      x: cx, y: cy, r: p.r,
    });
    x += d;
    rowHeight = Math.max(rowHeight, d);
  }
  // Всю картину ставим центром в начало координат.
  let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
  for (const g of groups) { x0 = Math.min(x0, g.x - g.r); x1 = Math.max(x1, g.x + g.r); y0 = Math.min(y0, g.y - g.r); y1 = Math.max(y1, g.y + g.r); }
  const mx = (x0 + x1) / 2, my = (y0 + y1) / 2;
  for (const pt of positions.values()) { pt.x -= mx; pt.y -= my; }
  for (const g of groups) { g.x -= mx; g.y -= my; }
  return { positions, groups, groupOf };
}
