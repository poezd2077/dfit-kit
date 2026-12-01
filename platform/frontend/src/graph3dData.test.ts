import { describe, expect, it } from 'vitest';
import { escapeGraphLabel, graph3dData } from './graph3dData';
import { DEFAULT_FILTER, filterGraph } from './graphLayout';
import { networkColor, TYPE_COLORS } from './util';
import type { GraphData } from './types';

const data: GraphData = {
  nodes: [
    { id: 'i:1', kind: 'incident', ref: 1, label: '<img src=x onerror="alert(1)">', network: 1, status: 'open' },
    { id: 'i:2', kind: 'incident', ref: 2, label: 'Вторая сеть', network: 2, status: 'closed' },
    { id: 'x:email:a', kind: 'indicator', type: 'email', label: 'a@example.test', degree: 2 },
  ],
  edges: [{ source: 'i:1', target: 'x:email:a' }, { source: 'i:2', target: 'x:email:a' }],
};
describe('данные 3D-графа', () => {
  it('сохраняет id, маршруты, соседей и помечает мосты', () => {
    const result = graph3dData(data);
    expect(result.nodes.map((n) => n.id)).toEqual(data.nodes.map((n) => n.id));
    expect(result.links).toEqual(data.edges.map((e, i) => ({ ...e, bridge: i === 1 })));
    expect(result.nodes[0].to).toBe('/incidents/1');
    expect(result.nodes[2].to).toBe('/indicator/email/a%40example.test');
    expect(result.nodes[2].neighbors).toEqual(new Set(['i:1', 'i:2']));
    expect(result.nodes[0].center).not.toEqual(result.nodes[1].center);
  });
  it('задаёт цвета типов, статусов и сетей', () => {
    expect(graph3dData(data).nodes.map((n) => n.color)).toEqual(['#ececec', '#6a6a72', TYPE_COLORS.email]);
    expect(graph3dData(data, 'network').nodes[0].color).toBe(networkColor(1));
    expect(graph3dData(data, 'network').nodes[1].color).toBe(networkColor(2));
  });
  it('детерминирован при перестановке входа и не меняет исходные данные', () => {
    const before = JSON.stringify(data);
    const a = graph3dData(data);
    const b = graph3dData({ nodes: [...data.nodes].reverse(), edges: [...data.edges].reverse() });
    expect(a.nodes).toEqual(b.nodes);
    a.nodes[0].x = 999; a.links[0].source = a.nodes[0];
    expect(JSON.stringify(data)).toBe(before);
  });
  it('притягивает узлы одной сети к общему центру, сохраняет конечные координаты', () => {
    const expanded: GraphData = { ...data, nodes: [...data.nodes,
      { id: 'i:3', kind: 'incident', ref: 3, label: 'Та же сеть', network: 1 },
    ], edges: [...data.edges, { source: 'i:3', target: 'x:email:a' }] };
    const result = graph3dData(expanded);
    expect(result.nodes.find((n) => n.id === 'i:1')!.center).toEqual(result.nodes.find((n) => n.id === 'i:3')!.center);
    expect(result.nodes.find((n) => n.id === 'i:1')!.center).toEqual(result.nodes.find((n) => n.kind === 'indicator')!.center);
    for (const n of result.nodes) expect([n.x, n.y, n.z, ...Object.values(n.center)].every(Number.isFinite)).toBe(true);
  });
  it('использует результат общих фильтров и пропускает оборванные рёбра', () => {
    const filtered = filterGraph(data, { ...DEFAULT_FILTER, minSize: 1, network: 2 });
    expect(graph3dData(filtered).nodes.map((n) => n.id)).toEqual(['i:2', 'x:email:a']);
    expect(graph3dData({ nodes: [], edges: data.edges })).toEqual({ nodes: [], links: [] });
  });
  it('экранирует разметку и кавычки пользовательской подписи', () => {
    expect(escapeGraphLabel(data.nodes[0].label)).toBe('&lt;img src=x onerror=&quot;alert(1)&quot;&gt;');
    expect(escapeGraphLabel("&<>'\"щёә")).toBe('&amp;&lt;&gt;&#39;&quot;щёә');
  });
});

describe('сферическая раскладка 3D', () => {
  it('распределяет сети равномерно по объёму, а не рядами или в одной плоскости', () => {
    const sample: GraphData = { nodes: [], edges: [] };
    for (let i = 0; i < 64; i++) {
      sample.nodes.push({ id: `i:${i}`, kind: 'incident', ref: i, network: i, label: `Сеть ${i}` });
    }
    const nodes = graph3dData(sample).nodes;
    const radius = Math.hypot(...Object.values(nodes[0].center));
    for (const n of nodes) expect(Math.hypot(...Object.values(n.center))).toBeCloseTo(radius, 8);
    for (const axis of ['x', 'y', 'z'] as const) {
      expect(Math.max(...nodes.map((n) => n.center[axis]))).toBeGreaterThan(radius * 0.9);
      expect(Math.min(...nodes.map((n) => n.center[axis]))).toBeLessThan(-radius * 0.9);
      expect(Math.abs(nodes.reduce((sum,n) => sum + n.center[axis], 0) / nodes.length)).toBeLessThan(radius * 0.03);
    }
  });
  it('одна большая сеть тоже имеет глубину, а фиксированные координаты не дают ей схлопнуться', () => {
    const sample: GraphData = { nodes: [], edges: [] };
    for (let i = 0; i < 50; i++) sample.nodes.push({ id: `i:${i}`, kind: 'incident', network: 1, label: 'Инцидент' });
    const nodes = graph3dData(sample).nodes;
    for (const axis of ['x', 'y', 'z'] as const) expect(Math.max(...nodes.map((n) => n[axis])) - Math.min(...nodes.map((n) => n[axis]))).toBeGreaterThan(80);
    for (const n of nodes) expect([n.fx, n.fy, n.fz]).toEqual([n.x, n.y, n.z]);
  });
});

it('оставляет свободное пространство между узлами плотной сети', () => {
  const sample: GraphData = { nodes: [{ id: 'hub', kind: 'indicator', type: 'domain', label: 'load.test' }], edges: [] };
  for (let i = 0; i < 200; i++) {
    sample.nodes.push({ id: `i:${i}`, kind: 'incident', network: 1, label: 'Инцидент' });
    sample.edges.push({ source: `i:${i}`, target: 'hub' });
  }
  const nodes = graph3dData(sample).nodes;
  let closest = Infinity;
  for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
    closest = Math.min(closest, Math.hypot(nodes[i].x - nodes[j].x, nodes[i].y - nodes[j].y, nodes[i].z - nodes[j].z));
  }
  expect(closest).toBeGreaterThan(40);
});
