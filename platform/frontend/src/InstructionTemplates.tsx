import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { LANGUAGES } from './i18n';
import { Panel } from './ui';
import { buildInstruction, templatesFor, type InstructionContext } from './instructions';

// Только поручение и номер карточки: содержимое базы в черновик не подставляется.
export default function InstructionTemplates({ context, id }: { context: InstructionContext; id: number }) {
  const { t, i18n } = useTranslation();
  const uid = useId();
  const templates = templatesFor(context);
  const [selected, setSelected] = useState(templates[0]);
  const [language, setLanguage] = useState(() => LANGUAGES.find((l) => l.code === i18n.language)?.code ?? 'ru');
  const [maxWords, setMaxWords] = useState('300');
  const validLimit = /^\d+$/.test(maxWords) && Number(maxWords) >= 50 && Number(maxWords) <= 2000;
  const build = (template: string) => buildInstruction(t, {
    context, id, template, language, maxWords: Number(maxWords),
  });
  const [draft, setDraft] = useState(() => build(templates[0]));
  const [status, setStatus] = useState<'copied' | 'copyFailed' | null>(null);
  const [copying, setCopying] = useState(false);
  const copy = async () => {
    setCopying(true);
    try { await navigator.clipboard.writeText(draft); setStatus('copied'); }
    catch { setStatus('copyFailed'); }
    finally { setCopying(false); }
  };
  return <Panel title={t('aiTemplates.title')} flush={false}>
    <p className="note" style={{ marginTop: 0 }}>{t('aiTemplates.note')}</p>
    <details>
      <summary>{t('aiTemplates.open')}</summary>
      <label htmlFor={uid + '-template'}>{t('aiTemplates.template')}</label>
      <select id={uid + '-template'} value={selected} onChange={(e) => { setSelected(e.target.value); setStatus(null); }}>
        {templates.map((template) => <option key={template} value={template}>{t('aiTemplates.' + template)}</option>)}
      </select>
      <div className="fields">
        <div>
          <label htmlFor={uid + '-language'}>{t('aiTemplates.responseLanguage')}</label>
          <select id={uid + '-language'} value={language} onChange={(e) => { setLanguage(e.target.value as typeof language); setStatus(null); }}>
            {LANGUAGES.map((l) => <option key={l.code} value={l.code}>{l.label}</option>)}
          </select>
        </div>
        <div>
          <label htmlFor={uid + '-limit'}>{t('aiTemplates.maxWords')}</label>
          <input id={uid + '-limit'} type="number" min={50} max={2000} step={1} required value={maxWords}
            aria-invalid={!validLimit} aria-describedby={uid + '-limit-hint'}
            onChange={(e) => { setMaxWords(e.target.value); setStatus(null); }} />
        </div>
      </div>
      <p className="note" id={uid + '-limit-hint'}>{t('aiTemplates.limitHint')}</p>
      {!validLimit && <p role="alert">{t('aiTemplates.invalidLimit')}</p>}
      <p className="note">{t('aiTemplates.settingsHint')}</p>
      <div className="actions">
        <button type="button" className="ghost" disabled={!validLimit} onClick={() => { if (validLimit) { setDraft(build(selected)); setStatus(null); } }}>{t('aiTemplates.apply')}</button>
      </div>
      <p className="note">{t('aiTemplates.formatHint')}</p>
      <label htmlFor={uid + '-draft'}>{t('aiTemplates.draft')}</label>
      <textarea id={uid + '-draft'} rows={12} value={draft} onChange={(e) => { setDraft(e.target.value); setStatus(null); }} />
      <p className="note">{t('aiTemplates.local')}</p>
      <div className="actions">
        <button type="button" disabled={!draft.trim() || copying} onClick={() => void copy()}>{t('aiTemplates.copy')}</button>
      </div>
      <p role="status" aria-live="polite">{status && t('aiTemplates.' + status)}</p>
    </details>
  </Panel>;
}
