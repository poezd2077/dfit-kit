import { createInstance } from 'i18next';
import { describe, expect, it } from 'vitest';
import { buildInstruction, templatesFor } from './instructions';
import { en, kk, ru } from './locales';

const resources = { ru: { translation: ru }, en: { translation: en }, kk: { translation: kk } };
const sections = {
  ru: ['1. Факты', '2. Гипотезы', '3. Источники', '4. Ограничения'],
  en: ['1. Facts', '2. Hypotheses', '3. Sources', '4. Limitations'],
  kk: ['1. Фактілер', '2. Болжамдар', '3. Дереккөздер', '4. Шектеулер'],
};
const missing = {
  ru: ['Нет данных', 'Дата неизвестна'],
  en: ['No data', 'Date unknown'],
  kk: ['Дерек жоқ', 'Күні белгісіз'],
};

describe('единый формат поручения', () => {
  for (const uiLanguage of ['ru', 'kk', 'en']) {
    for (const responseLanguage of ['ru', 'kk', 'en'] as const) {
      it(`интерфейс ${uiLanguage}, формат ответа ${responseLanguage}: все шаблоны`, async () => {
        const i18n = createInstance();
        await i18n.init({ resources, lng: uiLanguage, fallbackLng: 'ru', interpolation: { escapeValue: false } });
        for (const context of ['incident', 'network'] as const) {
          for (const template of templatesFor(context)) {
            const text = buildInstruction(i18n.t, { context, id: 42, template, language: responseLanguage, maxWords: 75 });
            let previous = -1;
            for (const heading of sections[responseLanguage]) {
              const index = text.indexOf(heading);
              expect(index).toBeGreaterThan(previous);
              previous = index;
            }
            for (const emptyMessage of missing[responseLanguage]) expect(text).toContain(emptyMessage);
            expect(text).toContain('[S1]');
            expect(text).toContain('[S2]');
            expect(text).toContain('URL');
            expect(text).toContain('42');
            expect(text).toContain('75');
            expect(text).not.toMatch(/aiTemplates\.|{{|undefined/);
          }
        }
      });
    }
  }
});
