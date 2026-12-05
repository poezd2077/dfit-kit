import AudioTranscript from './AudioTranscript';
import ImageMatches, {ImagePreparation} from './ImageMatches';
import { useAuth } from './auth';
import { can } from './permissions';
import { useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { useInfiniteQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { download, get, post, postEvidence } from './api';
import { useToast } from './toast';
import { Panel } from './ui';
import { incidentPath } from './util';

interface Evidence {
  id: number; incident_id: number; filename: string; source: string; source_url: string | null;
  audio_mime?: string | null; image_mime?: string | null; received_date: string; archived_at: string; uploaded_by: string; byte_size: number; sha256: string;
}
interface EvidencePage { items: Evidence[]; next_before: number | null }
function today() {
  const date = new Date(); date.setMinutes(date.getMinutes() - date.getTimezoneOffset());
  return date.toISOString().slice(0, 10);
}

export default function EvidenceArchive({ id, description }: { id: number; description?: string }) {
  const { user } = useAuth();
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [source, setSource] = useState('');
  const [url, setUrl] = useState('');
  const [date, setDate] = useState(today);
  const [uploading, setUploading] = useState(false);
  const [checking, setChecking] = useState<number | null>(null);
  const [verified, setVerified] = useState<number[]>([]);
  const [error, setError] = useState('');
  const [saved, setSaved] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const list = useInfiniteQuery({
    queryKey: ['evidence', id], enabled: open, initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => get<EvidencePage>(`/incidents/${id}/evidence${pageParam ? '?before=' + pageParam : ''}`),
    getNextPageParam: (last) => last.next_before ?? undefined,
  });
  const upload = async (e: FormEvent) => {
    e.preventDefault();
    if (!file || uploading) return;
    setSaved(false); setError('');
    if (!file.size || file.size > 5 * 1024 * 1024) { setError(t('ocr.fileSize')); return; }
    setUploading(true);
    try {
      await postEvidence(`/incidents/${id}/evidence/upload`, file, { source, source_url: url.trim() || null, received_date: date });
      setFile(null); if (input.current) input.current.value = '';
      setSaved(true);
      await Promise.all([qc.invalidateQueries({ queryKey: ['evidence', id] }), qc.invalidateQueries({ queryKey: ['incident', String(id)] })]);
    } catch (e) { setError(e instanceof Error ? e.message : t('common.error')); }
    finally { setUploading(false); }
  };
  const verify = async (item: Evidence) => {
    if (checking != null) return;
    setChecking(item.id); setError(''); setVerified((items) => items.filter((id) => id !== item.id));
    try {
      await post(`/incidents/${item.incident_id}/evidence/${item.id}/verify`);
      setVerified((items) => [...items, item.id]);
    } catch (e) { setError(e instanceof Error ? e.message : t('common.error')); }
    finally { setChecking(null); }
  };
  return <Panel title={t('evidence.title')} flush={false}>
    <p className="note" style={{ marginTop: 0 }}>{t('evidence.note')}</p>
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>{t('evidence.open')}</summary>
      {can(user, 'evidence.upload') && <form onSubmit={(e) => void upload(e)}>
        <label htmlFor={'evidence-file-' + id}>{t('ocr.file')}</label>
        <input ref={input} id={'evidence-file-' + id} type="file" required disabled={uploading} onChange={(e) => { setFile(e.target.files?.[0] ?? null); setSaved(false); }} />
        <label htmlFor={'evidence-source-' + id}>{t('evidence.source')}</label>
        <input id={'evidence-source-' + id} required maxLength={300} value={source} disabled={uploading} onChange={(e) => setSource(e.target.value)} />
        <label htmlFor={'evidence-url-' + id}>{t('evidence.url')}</label>
        <input id={'evidence-url-' + id} type="url" maxLength={1000} value={url} disabled={uploading} onChange={(e) => setUrl(e.target.value)} />
        <label htmlFor={'evidence-date-' + id}>{t('evidence.received')}</label>
        <input id={'evidence-date-' + id} type="date" required value={date} disabled={uploading} onChange={(e) => setDate(e.target.value)} />
        <p className="note">{t('evidence.limits')}</p>
        <div className="actions"><button disabled={!file || uploading || !source.trim() || !date}>{uploading ? t('common.loading') : t('evidence.upload')}</button></div>
      </form>}
      {error && <p className="wrap" role="alert">{error}</p>}
      {saved && <p role="status">{t('evidence.saved')}</p>}
      {open && can(user,'images.compare') && <ImagePreparation id={id}/>}
      <h3>{t('evidence.materials')}</h3>
      {list.isPending && <p>{t('common.loading')}</p>}
      {list.error && <p role="alert">{list.error.message}</p>}
      {list.data && !list.data.pages[0].items.length && <p className="dim">{t('evidence.empty')}</p>}
      <div className="grid">{list.data?.pages.flatMap((page) => page.items).map((item) => <article key={item.id} style={{ border: '1px solid var(--line2)', padding: 10 }}>
        <strong className="wrap">#{item.id} · {item.filename}</strong>
        {item.incident_id !== id && <p><Link to={incidentPath(item.incident_id)}>{t('evidence.originalIncident', { id: item.incident_id })}</Link></p>}
        <p className="wrap">{t('evidence.source')}: {item.source}</p>
        {item.source_url && <p className="wrap"><a href={item.source_url} target="_blank" rel="noopener noreferrer nofollow">{item.source_url}</a></p>}
        <p>{t('evidence.received')}: {item.received_date}<br />{t('evidence.archived')}: {item.archived_at} UTC · {item.uploaded_by}<br />{t('evidence.size', { n: item.byte_size })}</p>
        <p className="mono wrap">SHA-256: {item.sha256}</p>
        <div className="actions">
          <button type="button" className="ghost" onClick={() => void download(`/incidents/${item.incident_id}/evidence/${item.id}/download`, item.filename).catch(toast.error)}>{t('evidence.download')}</button>
          <button type="button" className="ghost" onClick={() => void download(`/incidents/${item.incident_id}/evidence/${item.id}/manifest.json`, `evidence-${item.id}.json`).catch(toast.error)}>{t('evidence.manifest')}</button>
          {can(user, 'evidence.verify') && <button type="button" className="ghost" disabled={checking != null} onClick={() => void verify(item)}>{t('evidence.verify')}</button>}
        </div>
        {can(user,'audio.use') && item.audio_mime && <AudioTranscript id={item.incident_id} eid={item.id} mime={item.audio_mime} description={item.incident_id===id?description:undefined}/>}
        {can(user,'images.compare') && item.image_mime && <ImageMatches id={item.incident_id} eid={item.id}/>}
        {verified.includes(item.id) && <p role="status">{t('evidence.verified')}</p>}
      </article>)}</div>
      {list.hasNextPage && <div className="actions"><button type="button" className="ghost" disabled={list.isFetchingNextPage} onClick={() => void list.fetchNextPage()}>{t('evidence.more')}</button></div>}
      <p className="note">{t('evidence.integrityNote')}</p>
    </details>
  </Panel>;
}
