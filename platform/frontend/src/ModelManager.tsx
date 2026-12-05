import { useEffect, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, post } from './api';

type Action = 'install' | 'update' | 'verify' | 'delete';
interface Model { name: string; size: number }
interface CatalogModel { name: string; download_bytes: number; disk_bytes: number; memory_bytes: number; url: string }
interface Job { id: string; action: Action; model: string; state: string; phase: string;
  completed: number; total: number; started_at: string; finished_at: string | null; digest?: string; error: { message: string } | null }
interface Management { catalog: CatalogModel[]; jobs: Job[]; busy: boolean; disk_free_bytes: number | null }

export default function ModelManager({ models, selected, embeddingSelected, runtimeUp }: { models: Model[]; selected: string | null; embeddingSelected?: string | null; runtimeUp: boolean }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [pending, setPending] = useState<{ action: Action; model: string } | null>(null);
  const [hfRepository, setHfRepository] = useState('');
  const [sending, setSending] = useState(false);
  const [error, setError] = useState('');
  const [awaiting, setAwaiting] = useState(false);
  const previous = useRef('');
  const query = useQuery({ queryKey: ['model-management'], queryFn: () => get<Management>('/settings/ai/models'),
    refetchInterval: (q) => q.state.data?.busy || awaiting ? 1000 : 10000 });
  useEffect(() => {
    if (!query.data) return;
    const signature = query.data.jobs.map((j) => j.id + j.state).join(',');
    if (signature !== previous.current) {
      previous.current = signature;
      void qc.invalidateQueries({ queryKey: ['ai-settings'] });
    }
  }, [query.data, qc]);
  const gib = (bytes: number) => (bytes / 1024 ** 3).toFixed(1);
  const busy = sending || awaiting || query.data?.busy === true;
  const run = async () => {
    if (!pending || busy) return;
    setSending(true); setError('');
    try {
      await post('/settings/ai/models', pending);
      setPending(null); setAwaiting(true);
      await query.refetch();
      await qc.invalidateQueries({ queryKey: ['ai-settings'] });
      setAwaiting(false);
    } catch (e) { setError(e instanceof Error ? e.message : t('common.error')); }
    finally { setSending(false); setAwaiting(false); }
  };
  const button = (action: Action, model: string) => <button key={action} type="button" className="ghost"
    disabled={busy || !runtimeUp || (action === 'delete' && (selected === model || embeddingSelected === model))}
    onClick={() => { setError(''); setPending({ action, model }); }}>{t('modelManager.actions.' + action)}</button>;
  return <div style={{ marginTop: 24 }}>
    <h3>{t('modelManager.title')}</h3>
    <p className="note">{t('modelManager.note')}</p>
    <form onSubmit={(e) => {
      e.preventDefault();
      if (busy || !runtimeUp || !hfRepository.trim()) return;
      setError('');
      setPending({ action: 'install', model: hfRepository.trim() });
    }}>
      <label htmlFor="hugging-face-model">{t('modelManager.hfRepository')}</label>
      <input id="hugging-face-model" value={hfRepository} onChange={(e) => setHfRepository(e.target.value)}
        placeholder="https://huggingface.co/owner/model-GGUF" aria-describedby="hugging-face-tip"
        maxLength={300} autoComplete="off" spellCheck={false} />
      <p id="hugging-face-tip" className="note">{t('modelManager.hfHint')}{' '}
        <a href="https://huggingface.co/models?library=gguf" target="_blank" rel="noopener noreferrer">{t('modelManager.hfCatalog')}</a>
      </p>
      <div className="actions">
        <button disabled={busy || !runtimeUp || !hfRepository.trim()}>{t('modelManager.hfInstall')}</button>
      </div>
    </form>
    {query.error && <p role="alert">{query.error.message} <button type="button" className="ghost" onClick={() => void query.refetch()}>{t('aiModels.refresh')}</button></p>}
    {error && <p role="alert">{error}</p>}
    {pending && <div role="group" aria-label={t('modelManager.confirmTitle')} style={{ border: '1px solid var(--line2)', padding: 12 }}>
      <p>{t('modelManager.confirm', { action: t('modelManager.actions.' + pending.action), model: pending.model })}</p>
      <p className="note">{t(pending.action === 'delete' ? 'modelManager.deleteNote' : pending.action === 'install' || pending.action === 'update' ? 'modelManager.downloadNote' : 'modelManager.verifyNote')}</p>
      <div className="actions"><button type="button" disabled={busy} onClick={() => void run()}>{t('modelManager.start')}</button>
        <button type="button" className="ghost" disabled={sending} onClick={() => setPending(null)}>{t('common.cancel')}</button></div>
    </div>}
    {query.data && <>
      <p className="note">{query.data.disk_free_bytes == null ? t('modelManager.diskUnknown') : t('modelManager.diskFree', { n: gib(query.data.disk_free_bytes) })}</p>
      <h4>{t('modelManager.catalog')}</h4>
      <p className="note">{t('modelManager.estimates')}</p>
      <div className="grid">{query.data.catalog.map((m) => <article key={m.name} style={{ border: '1px solid var(--line2)', padding: 10 }}>
        <strong className="mono">{m.name}</strong>
        <p>{t('modelManager.requirements', { download: gib(m.download_bytes), disk: gib(m.disk_bytes), memory: gib(m.memory_bytes) })}</p>
        <p><a href={m.url} target="_blank" rel="noopener noreferrer">{t('modelManager.modelPage')}</a></p>
        {models.some((installed) => installed.name === m.name) ? <span>{t('modelManager.installed')}</span> : button('install', m.name)}
      </article>)}</div>
      <h4>{t('modelManager.installed')}</h4>
      {models.map((m) => <article key={m.name} style={{ borderBottom: '1px solid var(--line2)', padding: '10px 0' }}>
        <strong className="mono wrap">{m.name}</strong> · {t('aiModels.size', { n: gib(m.size) })}
        <div className="actions">{(['verify', 'update', 'delete'] as Action[]).map((a) => button(a, m.name))}</div>
        {(selected === m.name || embeddingSelected === m.name) && <p className="note">{t('modelManager.selectedNote')}</p>}
      </article>)}
      <h4>{t('modelManager.operations')}</h4>
      {!query.data.jobs.length && <p className="dim">{t('modelManager.noJobs')}</p>}
      {query.data.jobs.map((job) => <article key={job.id} style={{ borderBottom: '1px solid var(--line2)', padding: '10px 0' }}>
        <strong className="wrap">{t('modelManager.actions.' + job.action)} · {job.model}</strong>
        <p role="status">{t('jobs.states.' + job.state)}{job.state === 'running' && ' · ' + t('modelManager.phases.' + job.phase)}</p>
        {job.state === 'running' && job.total > 0 && <><progress style={{ width: '100%' }} max={job.total} value={job.completed} aria-label={t('modelManager.progress')} /><p>{t('modelManager.transferred', { completed: gib(job.completed), total: gib(job.total) })}</p></>}
        {['queued','running','cancel_requested'].includes(job.state) && <button type="button" className="ghost" disabled={job.state === 'cancel_requested'} onClick={() => void post(`/jobs/${job.id}/cancel`, {}).then(() => query.refetch()).catch(e => setError(e.message))}>{t('jobs.cancel')}</button>}
        {job.error && <p role="alert">{job.error.message}</p>}
        {job.digest && <p className="mono wrap">{t('modelManager.digest')}: {job.digest}</p>}
        <p className="note">{job.started_at}{job.finished_at && ' → ' + job.finished_at}</p>
      </article>)}
      <p className="note">{t('jobs.history')}</p>
    </>}
  </div>;
}
