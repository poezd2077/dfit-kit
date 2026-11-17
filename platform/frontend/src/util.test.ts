import { describe, expect, it } from 'vitest';
import { around, indicatorPath, isAdmin, isStaff, networkColor, percent } from './util';
import type { GraphData } from './types';

const graph: GraphData = {
  nodes: ['i:1', 'x:phone:+7', 'i:2', 'x:domain:a.test', 'i:3', 'i:9'].map((id) => ({
    id, kind: id.startsWith('i:') ? 'incident' as const : 'indicator' as const, label: id,
  })),
  edges: [
    { source: 'i:1', target: 'x:phone:+7' }, { source: 'i:2', target: 'x:phone:+7' },
    { source: 'i:2', target: 'x:domain:a.test' }, { source: 'i:3', target: 'x:domain:a.test' },
  ],
};

describe('around', () => {
  it('берёт соседей на заданную глубину', () => {
    expect(around(graph, 'i:1', 1).nodes.map((n) => n.id)).toEqual(['i:1', 'x:phone:+7']);
    expect(around(graph, 'i:1', 2).nodes.map((n) => n.id)).toEqual(['i:1', 'x:phone:+7', 'i:2']);
    expect(around(graph, 'i:1', 4).nodes).toHaveLength(5);
  });
  it('не тянет несвязанные узлы и чужие рёбра', () => {
    const part = around(graph, 'i:1', 2);
    expect(part.nodes.some((n) => n.id === 'i:9')).toBe(false);
    expect(part.edges).toHaveLength(2);
  });
  it('для неизвестного узла возвращает пустой граф', () => {
    expect(around(graph, 'i:404', 3)).toEqual({ nodes: [], edges: [] });
  });
});

describe('ссылки и роли', () => {
  it('кодирует значение индикатора в адресе', () => {
    expect(indicatorPath('phone', '+7700 1')).toBe('/indicator/phone/%2B7700%201');
    expect(indicatorPath('url', 'https://a.test/p?x=1')).toBe('/indicator/url/https%3A%2F%2Fa.test%2Fp%3Fx%3D1');
  });
  it('различает роли', () => {
    expect([isStaff('admin'), isStaff('investigator'), isStaff('user'), isStaff(undefined)]).toEqual([true, true, false, false]);
    expect([isAdmin('admin'), isAdmin('investigator')]).toEqual([true, false]);
  });
  it('переводит уверенность в проценты', () => {
    expect([percent(1), percent(0.8), percent(0.666)]).toEqual([100, 80, 67]);
  });
});

describe('цвета сетей', () => {
  it('одна сеть — всегда один цвет, соседние номера различаются', () => {
    expect(networkColor(17)).toBe(networkColor(17));
    expect(networkColor(1)).not.toBe(networkColor(2));
    for (const id of [0, 1, 5, 99, 1296]) expect(networkColor(id)).toMatch(/^#[0-9a-f]{6}$/);
  });
});
