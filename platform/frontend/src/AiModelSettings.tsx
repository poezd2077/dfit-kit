import { useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, put } from './api';
import ModelManager from './ModelManager';
import { useToast } from './toast';
import { ErrorPanel, Loading, Panel } from './ui';

interface AiSettings {
  selected_model: string | null;
  embedding_model?: string | null;
  models: { name: string; size: number }[];
  service_up?: boolean;
  runtime_configured: boolean;
  runtime_up: boolean;
  selected_available: boolean;
  management_busy?: boolean;
}

export default function AiModelSettings() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const toast = useToast();
  const { data, error, isFetching, refetch } = useQuery({ queryKey: ['ai-settings'], queryFn: () => get<AiSettings>('/settings/ai') });
  const [draft, setDraft] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;
  const model = draft ?? data.selected_model ?? '';
  const listed = data.models.some((m) => m.name === model);
  const canSave = model !== (data.selected_model ?? '') && (!model || (data.runtime_up && listed && !data.management_busy));
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!canSave || saving) return;
    setSaving(true);
    try {
      await put('/settings/ai', { model });
      setDraft(null);
      await qc.invalidateQueries({ queryKey: ['ai-settings'] });
      toast.show(t('aiModels.saved'));
    } catch (e) { toast.error(e); }
    finally { setSaving(false); }
  };
  return <Panel title={t('aiModels.title')} flush={false}>
    <p className="note" style={{ marginTop: 0 }}>{t('aiModels.note')}</p>
    <p>{t('aiModels.current')}: <span className="mono wrap">{data.selected_model ?? t('aiModels.none')}</span></p>
    <p role="status">{data.service_up === false ? t('aiModels.serviceDown') : !data.runtime_configured ? t('aiModels.notConfigured')
      : !data.runtime_up ? t('aiModels.unavailable') : !data.models.length ? t('aiModels.empty') : t('aiModels.ready')}</p>
    {data.selected_model && data.runtime_up && !data.selected_available && <p className="note">{t('aiModels.missing')}</p>}
    <form onSubmit={(e) => void save(e)}>
      <label htmlFor="ai-model">{t('aiModels.select')}</label>
      <select id="ai-model" value={model} disabled={saving} onChange={(e) => setDraft(e.target.value)}>
        <option value="">{t('aiModels.none')}</option>
        {model && !listed && <option value={model} disabled>{model} — {t('aiModels.notAvailable')}</option>}
        {data.models.map((m) => <option key={m.name} value={m.name}>{m.name} · {t('aiModels.size', { n: (m.size / 1024 ** 3).toFixed(1) })}</option>)}
      </select>
      <div className="actions">
        <button disabled={!canSave || saving}>{t('common.save')}</button>
        <button type="button" className="ghost" disabled={saving || isFetching} onClick={() => void refetch()}>{t('aiModels.refresh')}</button>
        {draft != null && <button type="button" className="ghost" disabled={saving} onClick={() => setDraft(null)}>{t('common.cancel')}</button>}
      </div>
    </form>
    <ModelManager models={data.models} selected={data.selected_model} embeddingSelected={data.embedding_model} runtimeUp={data.runtime_up} />
  </Panel>;
}
