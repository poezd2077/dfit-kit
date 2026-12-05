import SpecialistAgent from '../SpecialistAgent';
import { useAuth } from '../auth';
import { can } from '../permissions';
// Находки Collector Service из открытых источников: следователь принимает их в инцидент или отклоняет.
import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import { get, post } from '../api';
import { useToast } from '../toast';
import type { Finding, FindingList, FindingStatus } from '../types';
import { Empty, ErrorPanel, IndicatorLink, Loading, PageHead, Panel, TypeTag } from '../ui';
import { incidentPath } from '../util';

const STATUSES: FindingStatus[] = ['new', 'accepted', 'rejected'];
const PAGE = 50;

export function sourceLabel(t: TFunction, source: string): string {
  const [kind, rest] = source.split(':', 2);
  if (kind === 'telegram') return 'Telegram · @' + rest;
  if (kind === 'feed') return t('find.feed', { name: rest });
  return t('find.src.' + kind, { defaultValue: kind });
}

function Row({ f, checked, onCheck }: { f: Finding; checked: boolean; onCheck: (on: boolean) => void }) {
  const { t } = useTranslation();
  const { user } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [target, setTarget] = useState('');
  const [busy, setBusy] = useState(false);
  const act = async (fn: () => Promise<void>) => {
    setBusy(true);
    try { await fn(); await qc.invalidateQueries(); } catch (e) { toast.error(e); } finally { setBusy(false); }
  };
  const accept = () => act(async () => {
    const id = parseInt(target, 10);
    const res = await post<{ incident_id: number }>(`/findings/${f.id}/accept`, Number.isFinite(id) ? { incident_id: id } : {});
    toast.show(t('find.accepted', { incident: res.incident_id }));
    if (!Number.isFinite(id)) navigate(incidentPath(res.incident_id));
  });
  const reject = () => act(async () => { await post('/findings/reject', { ids: [f.id] }); });
  return (
    <div className="req finding">
      <div className="finding-head">
        {can(user, 'findings.reject') && f.status === 'new' && <input type="checkbox" aria-label={t('find.select', { id: f.id })} checked={checked} onChange={(e) => onCheck(e.target.checked)} />}
        <TypeTag type={f.type} />
        <IndicatorLink type={f.type} value={f.value} />
        {f.known && <span className="tag hit">{t('find.known')}</span>}
        {f.matched && <span className="tag">{t('find.like', { brand: f.matched })}</span>}
      </div>
      <div className="dim mono">
        {sourceLabel(t, f.source)} · {t('find.seen', { n: f.seen })} · {f.last_seen} UTC
        {f.url && <> · <a href={f.url} target="_blank" rel="noopener noreferrer nofollow">{t('find.open')}</a></>}
      </div>
      {f.context && <p className="wrap pre">{f.context}</p>}
      {f.status === 'new' ? (
        <div className="row" style={{ marginTop: 8 }}>
          {can(user, 'findings.accept') && <button className="fit" disabled={busy} onClick={() => void accept()}>{target ? t('find.addTo', { id: target }) : t('find.accept')}</button>}
          {can(user, 'findings.accept') && <input className="narrow" inputMode="numeric" placeholder={t('find.incidentNo')} aria-label={t('find.incidentNo')}
            value={target} onChange={(e) => setTarget(e.target.value.replace(/\D/g, ''))} />}
          {can(user, 'findings.reject') && <button className="ghost fit" disabled={busy} onClick={() => void reject()}>{t('find.reject')}</button>}
        </div>
      ) : (
        <div className="dim">
          {f.status === 'accepted' && f.incident_id
            ? <>{t('find.wasAccepted', { who: f.reviewer ?? '—' })} <Link to={incidentPath(f.incident_id)}>#{f.incident_id}</Link></>
            : t('find.wasRejected', { who: f.reviewer ?? '—' })}
          {f.comment && <> · {f.comment}</>}
        </div>
      )}
    </div>
  );
}

export function FindingsPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const [status, setStatus] = useState<FindingStatus>('new');
  const [source, setSource] = useState('');
  const [onlyKnown, setOnlyKnown] = useState(false);
  const [offset, setOffset] = useState(0);
  const [picked, setPicked] = useState<Set<number>>(new Set());
  const params = new URLSearchParams({ status, offset: String(offset), limit: String(PAGE) });
  if (source) params.set('source', source);
  if (onlyKnown) params.set('known', 'true');
  const { data, error } = useQuery({
    queryKey: ['findings', status, source, onlyKnown, offset],
    queryFn: () => get<FindingList>('/findings?' + params.toString()),
    refetchInterval: 30_000,
  });
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;
  const reset = (fn: () => void) => { fn(); setOffset(0); setPicked(new Set()); };
  const rejectPicked = async () => {
    try {
      const res = await post<{ rejected: number }>('/findings/reject', { ids: [...picked] });
      toast.show(t('find.rejectedN', { n: res.rejected }));
      setPicked(new Set());
      await qc.invalidateQueries();
    } catch (e) { toast.error(e); }
  };
  const pageIds = data.findings.filter((f) => f.status === 'new').map((f) => f.id);
  return (
    <div>
      <PageHead title={t('find.title')} extra={<span className="dim mono">{data.counts.new ?? 0} {t('find.waiting')}</span>} />
      <p className="note" style={{ margin: '0 0 12px' }}>{t('find.hint')}</p>
      <div className="row tabs" style={{ marginBottom: 12 }}>
        {STATUSES.map((s) => (
          <button key={s} className={s === status ? 'fit' : 'ghost fit'} onClick={() => reset(() => setStatus(s))}>
            {t('find.status.' + s)} <span className="mono">{data.counts[s] ?? 0}</span>
          </button>
        ))}
        <select aria-label={t('find.source')} value={source} onChange={(e) => reset(() => setSource(e.target.value))}>
          <option value="">{t('find.allSources')}</option>
          {data.sources.map((s) => <option key={s.source} value={s.source}>{t('find.src.' + s.source, { defaultValue: s.source })} ({s.count})</option>)}
        </select>
        <label className="check"><input type="checkbox" checked={onlyKnown} onChange={(e) => reset(() => setOnlyKnown(e.target.checked))} /> {t('find.onlyKnown')}</label>
      </div>
      {can(user,'specialists.collector') && <SpecialistAgent topic="collector" targetId={0} records={data.findings.map(f=>({id:f.id,label:f.type+': '+f.value}))}/>}
      <Panel title={t('find.list')} right={data.total} flush={false}>
        {can(user, 'findings.reject') && status === 'new' && pageIds.length > 0 && (
          <div className="row" style={{ marginBottom: 8 }}>
            <label className="check"><input type="checkbox" checked={pageIds.every((id) => picked.has(id))}
              onChange={(e) => setPicked(e.target.checked ? new Set(pageIds) : new Set())} /> {t('find.selectPage')}</label>
            <button className="ghost fit" disabled={!picked.size} onClick={() => void rejectPicked()}>{t('find.rejectPicked', { n: picked.size })}</button>
          </div>
        )}
        {data.findings.length ? data.findings.map((f) => (
          <Row key={f.id} f={f} checked={picked.has(f.id)} onCheck={(on) => setPicked((p) => {
            const next = new Set(p);
            if (on) next.add(f.id); else next.delete(f.id);
            return next;
          })} />
        )) : <Empty>{status === 'new' ? t('find.empty') : t('find.emptyOther')}</Empty>}
        {data.total > PAGE && (
          <div className="row" style={{ marginTop: 10 }}>
            <button className="ghost fit" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>←</button>
            <span className="dim mono">{offset + 1}–{Math.min(offset + PAGE, data.total)} / {data.total}</span>
            <button className="ghost fit" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>→</button>
          </div>
        )}
      </Panel>
    </div>
  );
}
