// Профили с этим ником на других сайтах: OSINT Service проверяет ник через Maigret.
import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { post } from './api';
import { useToast } from './toast';
import type { UsernameOsint } from './types';
import { Panel } from './ui';
import { compactErrors, ExtraFindings } from './IndicatorOsint';

const safeUrl = (u: string) => (/^https?:\/\//i.test(u) ? u : null);

export function UsernamePanel({ value, data, canCheck }: { value: string; data: UsernameOsint | null | undefined; canCheck: boolean }) {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [showAll, setShowAll] = useState(false);
  const r = data?.result;
  const profiles = r?.profiles ?? [];
  const shown = showAll ? profiles : profiles.slice(0, 30);
  const check = async () => {
    setBusy(true);
    try { await post('/indicator/username', { value }); toast.show(t('nick.started')); } catch (e) { toast.error(e); } finally { await qc.invalidateQueries(); setBusy(false); }
  };
  return (
    <Panel title={t('nick.title')} right={r ? <span className={profiles.length ? 'tag hit' : 'tag'}>{t('nick.found', { n: profiles.length })}</span> : undefined} flush={false}>
      {data?.pending && <p><span className="tag hit">{t('nick.pending')}</span></p>}
      {data?.error && <p className="note">{t('osint.failed', { why: data.error })}</p>}
      {!r ? <p className="dim" style={{ marginTop: 0 }}>{t('nick.notChecked')}</p> : profiles.length ? (
        <>
          <ul className="mentions">
            {shown.map((p) => {
              const href = safeUrl(p.url);
              return (
                <li key={p.site + p.url}>
                  <b>{p.site}</b>{' '}
                  {href ? <a className="mono wrap" href={href} target="_blank" rel="noopener noreferrer nofollow">{p.url}</a> : <span className="mono">{p.url}</span>}
                  {p.similar && <span className="tag"> {t('nick.similar')}</span>}
                  {p.tags.length > 0 && <span className="dim"> · {p.tags.slice(0, 3).join(', ')}</span>}
                </li>
              );
            })}
          </ul>
          {profiles.length > 30 && <div className="actions"><button className="ghost" onClick={() => setShowAll(!showAll)}>{showAll ? t('nick.less') : t('nick.all', { n: profiles.length })}</button></div>}
        </>
      ) : <p className="dim">{t('nick.none')}</p>}
      <ExtraFindings findings={r?.findings} />
      {r?.extra_errors && compactErrors(r.extra_errors).map((e) => <p className="note" key={e}>{e}</p>)}
      {r && <p className="note">{t('nick.checked', { n: r.sites_checked, who: data?.checked_by ?? '—', when: data?.checked_at })}</p>}
      <p className="note">{t('nick.caution')}</p>
      {canCheck && (
        <>
          <div className="actions"><button className="ghost" disabled={busy || !!data?.pending} onClick={() => void check()}>{busy ? t('osint.checking') : r ? t('nick.recheck') : t('nick.check')}</button></div>
          <p className="note">{t('nick.checkHint')}</p>
        </>
      )}
    </Panel>
  );
}
