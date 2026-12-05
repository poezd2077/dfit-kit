import {describe,it,expect} from 'vitest';
import {validGraphDate,graphPeriodError,timelineBins} from './graphTimeline';
describe('временная шкала графа',()=>{
 it('проверяет календарь и границы без локального часового пояса',()=>{
  expect(validGraphDate('2024-02-29')).toBe(true);expect(validGraphDate('2026-02-29')).toBe(false);expect(validGraphDate('0000-01-01')).toBe(false);expect(validGraphDate('2026-12-01T00:00:00')).toBe(false);
  expect(graphPeriodError('2026-12-03','2026-12-01')).toBe(true);expect(graphPeriodError('','2026-12-01')).toBe(false);
 });
 it('вставляет пустые интервалы, включает последний день и ограничивает число столбцов',()=>{
  const bins=timelineBins({min:'2026-12-01',max:'2026-12-03',total_edges:3,estimated_edges:1,bucket_days:1,buckets:[{date:'2026-12-01',count:2,estimated:1},{date:'2026-12-03',count:1,estimated:0}]});expect(bins.map(b=>b.count)).toEqual([2,0,1]);expect(bins[2].end).toBe('2026-12-03');
  expect(timelineBins({min:'2020-01-01',max:'2026-12-31',total_edges:0,estimated_edges:0,bucket_days:22,buckets:[]}).length).toBeLessThanOrEqual(120);
 });
});
