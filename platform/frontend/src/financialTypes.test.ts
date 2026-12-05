import { describe, expect, it } from 'vitest';
import { INDICATOR_TYPES, FINANCIAL_TYPES, TYPE_COLORS } from './util';
import { DEFAULT_FILTER, filterGraph } from './graphLayout';
import { graph3dData } from './graph3dData';
import type { GraphData } from './types';

describe('платёжные и криптовалютные индикаторы', () => {
  it('по умолчанию видны в 2D/3D и имеют отдельные цвета', () => {
    const data: GraphData = { nodes: [{id:'i:1',kind:'incident',ref:1,label:'Инцидент',status:'open'}, ...FINANCIAL_TYPES.map((type,n) => ({ id:'x:'+n,kind:'indicator' as const,type,label:'test' }))], edges:FINANCIAL_TYPES.map((_,n)=>({source:'i:1',target:'x:'+n})) };
    const filtered=filterGraph(data,{...DEFAULT_FILTER,minSize:1});
    expect(filtered.nodes).toHaveLength(FINANCIAL_TYPES.length+1);
    const rendered=graph3dData(filtered);
    for(const type of FINANCIAL_TYPES) {
      expect(INDICATOR_TYPES).toContain(type);
      expect(TYPE_COLORS[type]).toMatch(/^#[a-f0-9]{6}$/);
    }
    expect(new Set(FINANCIAL_TYPES.map((type)=>TYPE_COLORS[type])).size).toBe(FINANCIAL_TYPES.length);
    expect(rendered.nodes.filter((n)=>n.kind==='indicator').map((n)=>n.color)).toEqual(FINANCIAL_TYPES.map((type)=>TYPE_COLORS[type]));
  });
});
