import { describe, it, expect } from 'vitest';
import { graphOverview } from './graphDisplay';
import type { GraphData } from './types';
function large(): GraphData {
  const nodes: GraphData['nodes'] = [], edges: GraphData['edges'] = [];
  for (let i = 0; i < 2000; i++) {
    nodes.push({ id: `i:${i}`, kind: 'incident', label: `#${i}`, network: Math.floor(i / 25), ref: i });
    nodes.push({ id: `own:${i}`, kind: 'indicator', type: 'url', label: `https://sample.test/${i}` });
    edges.push({ source: `i:${i}`, target: `own:${i}` }, { source: `i:${i}`, target: `shared:${Math.floor(i / 25)}` });
  }
  for (let i = 0; i < 80; i++) nodes.push({ id: `shared:${i}`, kind: 'indicator', type: 'domain', label: `${i}.test` });
  return { nodes, edges, truncated: true };
}
describe('обзор плотного графа', () => {
  it('снижает число узлов, сохраняет все сети, реальные связи и исходные данные', () => {
    const data = large(), before = JSON.stringify(data), result = graphOverview(data);
    expect(result.nodes.length).toBeLessThanOrEqual(900);
    expect(new Set(result.nodes.filter((n) => n.kind === 'incident').map((n) => n.network)).size).toBe(80);
    const ids = new Set(result.nodes.map((n) => n.id));
    expect(result.edges.every((e) => ids.has(e.source) && ids.has(e.target))).toBe(true);
    expect(result.edges.every((e) => data.edges.includes(e))).toBe(true);
    expect(JSON.stringify(data)).toBe(before);
    expect(result.truncated).toBe(true);
  });
  it('сохраняет фокус и его одиночный признак, мост и его концы', () => {
    const data = large(); data.edges.push({ source: 'i:26', target: 'shared:0' });
    const ids = new Set(graphOverview(data, 'i:24').nodes.map((n) => n.id));
    for (const id of ['i:24', 'own:24', 'shared:0', 'i:26']) expect(ids.has(id)).toBe(true);
  });
  it('для небольших графов ничего не скрывает и не зависит от порядка входа', () => {
    const small: GraphData = { nodes: [], edges: [] }; expect(graphOverview(small)).toBe(small);
    const data = large();
    expect(graphOverview(data).nodes.map((n) => n.id).sort()).toEqual(graphOverview({ ...data, nodes: [...data.nodes].reverse(), edges: [...data.edges].reverse() }).nodes.map((n) => n.id).sort());
  });
});
