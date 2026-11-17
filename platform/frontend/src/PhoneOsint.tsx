// Сведения о номере от OSINT Service: офлайн-анализ номерного диапазона и упоминания в открытых источниках.
import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { post } from './api';
import { useToast } from './toast';
import type { OsintFinding, PhoneOsint } from './types';
import { Panel } from './ui';

type Mention = { url?: string; final_url?: string; title?: string; site?: string; verification_label?: string; fragment?: string };

const pick = (fs: OsintFinding[] | undefined, attr: string) => fs?.find((f) => f.attribute === attr)?.value;
const safeUrl = (u: unknown) => (typeof u === 'string' && /^https?:\/\//i.test(u) ? u : null);

export function PhoneOsintPanel({ value, osint, canCheck }: { value: string; osint: PhoneOsint | null | undefined; canCheck: boolean }) {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const [checking, setChecking] = useState(false);
  const off = osint?.offline;
  const men = osint?.mentions;
  const region = pick(off?.findings, 'phone.region') as { code?: string; name?: string } | undefined;
  const formats = pick(off?.findings, 'phone.formats') as { international?: string } | undefined;
  const valid = pick(off?.findings, 'phone.valid');
  const kind = pick(off?.findings, 'phone.number_type');
  const carrier = pick(off?.findings, 'phone.allocated_carrier');
  const mentions = (men?.findings ?? []).filter((f) => f.attribute === 'mention.phone' || f.attribute === 'mention.telegram');
  // Поисковик не вернул ничего ни на один запрос — «не найдено» тогда ничего не значит.
  const scope = pick(men?.findings, 'mention.phone_search_scope') as { queries_planned?: number; queries_with_results?: number; queries_failed?: number } | undefined;
  const blind = !!scope && (scope.queries_planned ?? 0) > 0 && (scope.queries_with_results ?? 0) === 0;
  const dash = <span className="dim">{t('an.unknown')}</span>;

  const check = async () => {
    setChecking(true);
    // Даже при ошибке офлайн-сведения могли обновиться — перечитываем страницу в любом случае.
    try { await post('/indicator/osint', { value }); toast.show(t('osint.started')); } catch (err) { toast.error(err); } finally { await qc.invalidateQueries(); setChecking(false); }
  };

  return (
    <Panel title={t('osint.title')} right={mentions.length ? <span className="tag hit">{t('osint.found', { n: mentions.length })}</span> : undefined} flush={false}>
      {off ? (
        <dl className="facts">
          <dt>{t('osint.valid')}</dt><dd>{valid === true ? t('osint.yes') : valid === false ? <span className="tag hit">{t('osint.invalid')}</span> : dash}</dd>
          <dt>{t('osint.region')}</dt><dd>{region ? `${region.name ?? ''} (${region.code ?? '—'})` : dash}</dd>
          <dt>{t('osint.kind')}</dt><dd>{typeof kind === 'string' ? kind : dash}</dd>
          <dt>{t('osint.carrier')}</dt><dd>{typeof carrier === 'string' ? carrier : dash}</dd>
          <dt>{t('osint.format')}</dt><dd className="mono">{formats?.international ?? dash}</dd>
        </dl>
      ) : <p className="dim" style={{ marginTop: 0 }}>{t('osint.notAnalyzed')}</p>}
      {off?.limitations.map((l) => <p className="note" key={l}>{l}</p>)}
      {off?.errors.map((e) => <p className="note" key={e}>{e}</p>)}

      <h3 className="sub">{t('osint.mentions')}</h3>
      {osint?.mentions_pending && <p><span className="tag hit">{t('osint.pending')}</span></p>}
      {osint?.mentions_error && <p className="note">{t('osint.failed', { why: osint.mentions_error })}</p>}
      {!men ? <p className="dim">{t('osint.noSearch')}</p> : mentions.length ? (
        <ul className="mentions">
          {mentions.map((f, i) => {
            const m = (f.value ?? {}) as Mention;
            const href = safeUrl(m.final_url) ?? safeUrl(m.url) ?? safeUrl(f.url);
            return (
              <li key={i}>
                {href ? <a href={href} target="_blank" rel="noopener noreferrer nofollow">{m.title || m.site || href}</a> : <span>{m.title || m.site}</span>}
                {m.site && <span className="dim mono"> · {m.site}</span>}
                {m.verification_label && <span className="tag"> {m.verification_label}</span>}
                {m.fragment && <div className="note">{m.fragment}</div>}
              </li>
            );
          })}
        </ul>
      ) : blind ? <p><span className="tag hit">{t('osint.blind')}</span></p> : <p className="dim">{t('osint.none')}</p>}
      {blind && <p className="note">{t('osint.blindHint', { n: scope?.queries_planned })}</p>}
      {men?.limitations.map((l) => <p className="note" key={l}>{l}</p>)}
      {men?.errors.map((e) => <p className="note" key={e}>{e}</p>)}
      {men && <p className="note">{t('osint.searched', { who: osint?.mentions_by ?? '—', when: osint?.mentions_at })}</p>}
      <p className="note">{t('osint.caution')}</p>
      {canCheck && (
        <>
          <div className="actions"><button className="ghost" disabled={checking || !!osint?.mentions_pending} onClick={() => void check()}>{checking ? t('osint.checking') : t('osint.check')}</button></div>
          <p className="note">{t('osint.checkHint')}</p>
        </>
      )}
    </Panel>
  );
}
