// Возможные ники из ФИО или похожие ники (двойники) — username-generation-guide в OSINT Service.
// Каждый вариант можно проверить через Maigret; варианты, которые уже есть в базе, помечены ссылкой.
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { post } from './api';
import { useToast } from './toast';
import type { UsernameOsint } from './types';
import { Panel } from './ui';
import { indicatorPath } from './util';

interface Candidate { username: string; how: string; incidents: number; check: UsernameOsint }

const safeUrl = (u: string) => (/^https?:\/\//i.test(u) ? u : null);

function Row({ c, from, canCheck }: { c: Candidate; from: { type: string; value: string }; canCheck: boolean }) {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const r = c.check.result;
  const check = async () => {
    setBusy(true);
    try {
      await post('/indicator/username', { value: c.username, from_type: from.type, from_value: from.value });
      toast.show(t('nick.started'));
    } catch (e) { toast.error(e); } finally { await qc.invalidateQueries({ queryKey: ['candidates'] }); setBusy(false); }
  };
  return (
    <li>
      <span className="mono">{c.username}</span> <span className="dim">· {c.how}</span>
      {c.incidents > 0 && <> <Link className="tag hit" to={indicatorPath('username', c.username)}>{t('cand.inDb', { n: c.incidents })}</Link></>}
      {c.check.pending && <> <span className="tag hit">{t('nick.pending')}</span></>}
      {r && <> <button className="link" onClick={() => setOpen(!open)}>{t('cand.profiles', { n: r.profiles.length })}</button></>}
      {canCheck && !c.check.pending && (
        <> <button className="ghost small" disabled={busy} onClick={() => void check()}>{r ? t('nick.recheck') : t('cand.check')}</button></>
      )}
      {c.check.error && <div className="note">{t('osint.failed', { why: c.check.error })}</div>}
      {open && r && (
        <ul className="mentions">
          {r.profiles.slice(0, 20).map((p) => {
            const href = safeUrl(p.url);
            return <li key={p.site + p.url}><b>{p.site}</b> {href ? <a className="mono wrap" href={href} target="_blank" rel="noopener noreferrer nofollow">{p.url}</a> : p.url}</li>;
          })}
        </ul>
      )}
    </li>
  );
}

export function UsernameCandidatesPanel({ type, value, canCheck }: { type: 'name' | 'username'; value: string; canCheck: boolean }) {
  const { t } = useTranslation();
  const [shown, setShown] = useState(false);
  const q = useQuery({
    queryKey: ['candidates', type, value],
    queryFn: () => post<{ candidates: Candidate[] }>('/indicator/username-candidates', { type, value }),
    enabled: shown,
    refetchInterval: (query) => (query.state.data?.candidates.some((c) => c.check.pending) ? 5000 : false),
  });
  const list = q.data?.candidates ?? [];
  return (
    <Panel title={t(type === 'name' ? 'cand.titleName' : 'cand.titleNick')} right={list.length ? list.length : undefined} flush={false}>
      {!shown ? (
        <>
          <p className="dim" style={{ marginTop: 0 }}>{t(type === 'name' ? 'cand.hintName' : 'cand.hintNick')}</p>
          <div className="actions"><button className="ghost" onClick={() => setShown(true)}>{t('cand.show')}</button></div>
        </>
      ) : q.error ? <p className="note">{String((q.error as Error).message)}</p> : !q.data ? <p className="dim">…</p> : list.length ? (
        <ul className="mentions">{list.map((c) => <Row key={c.username} c={c} from={{ type, value }} canCheck={canCheck} />)}</ul>
      ) : <p className="dim">{t('cand.none')}</p>}
      <p className="note">{t('cand.caution')}</p>
    </Panel>
  );
}
