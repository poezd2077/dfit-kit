import type { TFunction } from 'i18next';

export type InstructionContext = 'incident' | 'network';
export const templatesFor = (context: InstructionContext) =>
  context === 'incident' ? ['complaint', 'links', 'summary'] : ['links', 'summary'];

// Формат ответа переводится на выбранный язык ответа независимо от языка интерфейса.
export function buildInstruction(t: TFunction, options: {
  context: InstructionContext; id: number; template: string; language: string; maxWords: number;
}) {
  const { context, id, template, language, maxWords } = options;
  return [
    t(`aiTemplates.${context}`, { id }), t(`aiTemplates.${template}Prompt`), t('aiTemplates.rules'),
    t('aiTemplates.resultFormat', { lng: language }),
    t('aiTemplates.responseInstructions', { language: t('aiTemplates.languages.' + language), limit: maxWords }),
  ].join('\n\n');
}
