import { describe, expect, it } from 'vitest';
import { DEFAULT_FILTER, filterGraph, networkSizes, separateLayout } from './graphLayout';
import type { GraphData, GraphNode } from './types';

/** Две сети (из 4 и 3 инцидентов), мост между ними и два одиночных случая. */
function sample(): GraphData {
  const nodes: GraphNode[] = [];
  const edges: GraphData['edges'] = [];
  const degree = new Map<string, number>();
  const link = (inc: number, ind: string) => { edges.push({ source: 'i:' + inc, target: ind }); degree.set(ind, (degree.get(ind) ?? 0) + 1); };
  const incident = (id: number, network: number, status: 'open' | 'closed' = 'open') =>
    nodes.push({ id: 'i:' + id, kind: 'incident', ref: id, label: 'Инцидент ' + id, status, network });
  [1, 2, 3, 4].forEach((i) => { incident(i, 1, i === 4 ? 'closed' : 'open'); link(i, 'x:domain:a.test'); link(i, 'x:phone:+7700' + i); });
  [5, 6, 7].forEach((i) => { incident(i, 5); link(i, 'x:email:b@b.test'); });
  link(4, 'x:url:https://bridge.test'); link(5, 'x:url:https://bridge.test');
  incident(8, 8); link(8, 'x:phone:+77008');
  incident(9, 9);
  for (const [id, d] of degree) {
    const [, type, ...rest] = id.split(':');
    nodes.push({ id, kind: 'indicator', type: type as GraphNode['type'], label: rest.join(':'), degree: d });
  }
  return { nodes, edges };
}
const ids = (d: GraphData) => d.nodes.map((n) => n.id).sort();

describe('filterGraph', () => {
  it('по умолчанию прячет одиночные случаи', () => {
    const d = filterGraph(sample(), DEFAULT_FILTER);
    expect(d.nodes.filter((n) => n.kind === 'incident').map((n) => n.ref)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(ids(d)).not.toContain('x:phone:+77008');
    expect(networkSizes(sample()).get(1)).toBe(4);
  });
  it('показывает одиночные при размере от 1', () => {
    expect(filterGraph(sample(), { ...DEFAULT_FILTER, minSize: 1 }).nodes.filter((n) => n.kind === 'incident')).toHaveLength(9);
  });
  it('оставляет одну сеть и её признаки', () => {
    const d = filterGraph(sample(), { ...DEFAULT_FILTER, network: 5 });
    expect(ids(d)).toEqual(['i:5', 'i:6', 'i:7', 'x:email:b@b.test', 'x:url:https://bridge.test']);
  });
  it('фильтрует по типу признака и убирает их связи', () => {
    const d = filterGraph(sample(), { ...DEFAULT_FILTER, types: ['domain'] });
    expect(d.nodes.filter((n) => n.kind === 'indicator').map((n) => n.id)).toEqual(['x:domain:a.test']);
    expect(d.edges.every((e) => e.target === 'x:domain:a.test')).toBe(true);
  });
  it('прячет признаки из одного инцидента и фильтрует по статусу', () => {
    const d = filterGraph(sample(), { ...DEFAULT_FILTER, hideOneOff: true });
    expect(ids(d).filter((x) => x.startsWith('x:phone'))).toEqual([]);
    const closed = filterGraph(sample(), { ...DEFAULT_FILTER, status: 'closed', minSize: 1 });
    expect(closed.nodes.filter((n) => n.kind === 'incident').map((n) => n.ref)).toEqual([4]);
  });
});

describe('separateLayout', () => {
  const data = filterGraph(sample(), { ...DEFAULT_FILTER, minSize: 1 });
  const { positions, groups } = separateLayout(data);

  it('даёт место каждому узлу', () => {
    expect([...positions.keys()].sort()).toEqual(ids(data));
    for (const p of positions.values()) expect(Number.isFinite(p.x) && Number.isFinite(p.y)).toBe(true);
  });
  it('у каждой сети свой круг, крупные первыми, одиночные — в конце', () => {
    expect(groups.map((g) => [g.network, g.incidents])).toEqual([[1, 4], [5, 3], [null, 2]]);
  });
  it('круги сетей не пересекаются', () => {
    for (let i = 0; i < groups.length; i++) for (let j = i + 1; j < groups.length; j++) {
      const a = groups[i], b = groups[j];
      expect(Math.hypot(a.x - b.x, a.y - b.y)).toBeGreaterThanOrEqual(a.r + b.r);
    }
  });
  it('узлы сети лежат внутри её круга', () => {
    const g1 = groups[0];
    for (const id of ['i:1', 'i:2', 'i:3', 'i:4', 'x:domain:a.test']) {
      const p = positions.get(id)!;
      expect(Math.hypot(p.x - g1.x, p.y - g1.y)).toBeLessThanOrEqual(g1.r + 0.001);
    }
    // Мост встречается в обеих сетях поровну и уходит в сеть с меньшим номером.
    const b = positions.get('x:url:https://bridge.test')!;
    expect(Math.hypot(b.x - g1.x, b.y - g1.y)).toBeLessThanOrEqual(g1.r + 0.001);
  });
  it('знает, какие рёбра идут между сетями', () => {
    const { groupOf } = separateLayout(data);
    const cross = data.edges.filter((e) => groupOf.get(e.source) !== groupOf.get(e.target));
    expect(cross).toEqual([{ source: 'i:5', target: 'x:url:https://bridge.test' }]);
  });
  it('одинаковые данные — одинаковая картинка', () => {
    const again = separateLayout(data);
    expect([...again.positions.entries()]).toEqual([...positions.entries()]);
  });
});
