import { describe, expect, it } from 'vitest';
import { en, kk, ru } from './locales';

/** Все ключи словаря в виде «раздел.ключ». */
function keys(obj: object, prefix = ''): string[] {
  return Object.entries(obj).flatMap(([k, v]) =>
    typeof v === 'object' && v !== null ? keys(v, prefix + k + '.') : [prefix + k]);
}
function placeholders(obj: object): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  const walk = (o: object, prefix: string) => {
    for (const [k, v] of Object.entries(o)) {
      if (typeof v === 'object' && v !== null) walk(v, prefix + k + '.');
      else out[prefix + k] = (String(v).match(/{{\w+}}/g) ?? []).sort();
    }
  };
  walk(obj, '');
  return out;
}

describe('переводы', () => {
  it('во всех языках одни и те же ключи', () => {
    expect(keys(en).sort()).toEqual(keys(ru).sort());
    expect(keys(kk).sort()).toEqual(keys(ru).sort());
  });
  it('подстановки вида {{n}} совпадают', () => {
    expect(placeholders(en)).toEqual(placeholders(ru));
    expect(placeholders(kk)).toEqual(placeholders(ru));
  });
  it('нет пустых строк', () => {
    for (const dict of [ru, en, kk]) {
      const empty = Object.entries(placeholders(dict)).length - keys(dict).length;
      expect(empty).toBe(0);
      const flat = JSON.stringify(dict);
      expect(flat.includes('""')).toBe(false);
    }
  });
});
