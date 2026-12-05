import { useAuth } from './auth';
import { can } from './permissions';
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, post, postFile } from './api';
import { LANGUAGES } from './i18n';
import { Panel } from './ui';

interface Capabilities { service_up: boolean; available: boolean; languages: string[] }
interface OcrResult { text: string; language: string; pages: { page: number; text: string }[] }
const MAX_FILE = 5 * 1024 * 1024;
const MAX_TEXT = 50000;

export default function OcrPanel({ id, description }: { id: number; description: string }) {
  const { user } = useAuth();
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [language, setLanguage] = useState(i18n.language);
  const [busy, setBusy] = useState(false);
  const [saving, setSaving] = useState(false);
  const [result, setResult] = useState<OcrResult | null>(null);
  const [text, setText] = useState('');
  const [base, setBase] = useState('');
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);
  const caps = useQuery({ queryKey: ['ocr-capabilities'], queryFn: () => get<Capabilities>('/ocr/capabilities'), enabled: open });
  const ready = caps.data?.service_up && caps.data?.available;
  const supported = caps.data?.languages?.includes(language);
  const stale = result != null && base !== description;
  const recognize = async () => {
    if (!file || busy || saving || !ready || !supported) return;
    setError(''); setSaved(false); setResult(null); setText('');
    if (!file.size || file.size > MAX_FILE) { setError(t('ocr.fileSize')); return; }
    const type = ['application/pdf', 'image/png', 'image/jpeg'].includes(file.type) ? file.type
      : !file.type ? (/\.pdf$/i.test(file.name) ? 'application/pdf' : /\.png$/i.test(file.name) ? 'image/png' : /\.jpe?g$/i.test(file.name) ? 'image/jpeg' : '') : '';
    if (!type) { setError(t('ocr.fileType')); return; }
    setBusy(true); setBase(description);
    try {
      const data = await postFile<OcrResult>(`/incidents/${id}/ocr?language=${encodeURIComponent(language)}`, new Blob([file], { type }));
      setResult(data); setText(data.text);
    } catch (e) { setError(e instanceof Error ? e.message : t('common.error')); }
    finally { setBusy(false); }
  };
  const save = async () => {
    if (!result || stale || !text.trim() || text.length > MAX_TEXT || busy || saving) return;
    setSaving(true); setError('');
    try {
      await post(`/incidents/${id}/ocr/apply`, { text, expected_description: base });
      setResult(null); setText(''); setSaved(true);
      await qc.invalidateQueries({ queryKey: ['incident', String(id)] });
    } catch (e) { setError(e instanceof Error ? e.message : t('common.error')); }
    finally { setSaving(false); }
  };
  return <Panel title={t('ocr.title')} flush={false}>
    <p className="note" style={{ marginTop: 0 }}>{t('ocr.note')}</p>
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>{t('ocr.open')}</summary>
      {caps.isPending && <p role="status">{t('common.loading')}</p>}
      {(caps.error || (caps.data && !ready)) && <p role="alert">{t('ocr.unavailable')}</p>}
      {ready && !supported && <p role="alert">{t('ocr.missingLanguage')}</p>}
      <button type="button" className="ghost" disabled={caps.isFetching || busy || saving} onClick={() => void caps.refetch()}>{t('ocr.refresh')}</button>
      <label htmlFor={'ocr-language-' + id}>{t('ocr.language')}</label>
      <select id={'ocr-language-' + id} value={language} disabled={busy || saving} onChange={(e) => setLanguage(e.target.value)}>
        {LANGUAGES.map((l) => <option key={l.code} value={l.code}>{l.label}</option>)}
      </select>
      <label htmlFor={'ocr-file-' + id}>{t('ocr.file')}</label>
      <input id={'ocr-file-' + id} type="file" accept="application/pdf,image/png,image/jpeg,.pdf,.png,.jpg,.jpeg" disabled={busy || saving}
        onChange={(e) => { setFile(e.target.files?.[0] ?? null); setResult(null); setText(''); setError(''); setSaved(false); }} />
      <p className="note">{t('ocr.limits')}</p>
      <div className="actions"><button type="button" disabled={!file || busy || saving || !ready || !supported} onClick={() => void recognize()}>{busy ? t('ocr.running') : t('ocr.run')}</button></div>
      {error && <p className="wrap" role="alert">{error}</p>}
      {saved && <p role="status">{t('ocr.saved')}</p>}
      {result && <div>
        <p>{t('ocr.pages', { n: result.pages.length })} · {LANGUAGES.find((l) => l.code === result.language)?.label}</p>
        {!result.text.trim() && <p role="status">{t('ocr.empty')}</p>}
        <label htmlFor={'ocr-text-' + id}>{t('ocr.text')}</label>
        <textarea id={'ocr-text-' + id} rows={12} maxLength={MAX_TEXT} value={text} disabled={saving} onChange={(e) => setText(e.target.value)} />
        <p className="note">{t('ocr.review')}</p>
        <details><summary>{t('ocr.byPage')}</summary>{result.pages.map((page) => <div key={page.page}>
          <h4>{t('ocr.page', { n: page.page })}</h4><p className="wrap pre">{page.text || t('ocr.empty')}</p>
        </div>)}</details>
        {stale && <p role="alert">{t('ocr.stale')}</p>}
        <div className="actions">
          <button type="button" disabled={!can(user, 'incidents.edit') || stale || !text.trim() || text.length > MAX_TEXT || busy || saving} onClick={() => void save()}>{t('ocr.append')}</button>
          <button type="button" className="ghost" disabled={saving} onClick={() => { setResult(null); setText(''); setError(''); }}>{t('ocr.discard')}</button>
        </div>
      </div>}
    </details>
  </Panel>;
}
