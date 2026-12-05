// Сведения OSINT Service о номере, почте или ФИО: разбор без поиска по сайтам и упоминания в открытых источниках.
import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { post } from './api';
import { useToast } from './toast';
import type { IndicatorType, OsintFinding, PhoneOsint } from './types';
import { Panel } from './ui';

type Mention = { url?: string; final_url?: string; title?: string; site?: string; verification_label?: string; fragment?: string };

const pick = (fs: OsintFinding[] | undefined, attr: string) => fs?.find((f) => f.attribute === attr)?.value;
const safeUrl = (u: unknown) => (typeof u === 'string' && /^https?:\/\//i.test(u) ? u : null);

export const OSINT_TYPES: IndicatorType[] = ['phone', 'email', 'name', 'domain', 'url'];

/** Много одинаковых ошибок одного модуля (например, 16 запросов к DuckDuckGo с «HTTP 202») — одной строкой. */
export function compactErrors(errors: string[]): string[] {
  const byModule = new Map<string, string[]>();
  for (const e of errors) {
    const mod = e.split(':', 1)[0];
    byModule.set(mod, [...(byModule.get(mod) ?? []), e]);
  }
  return [...byModule.values()].flatMap((list) => (list.length > 3 ? [`${list[0]} … (ещё ${list.length - 1})`] : list));
}

/** Находки своих модулей OSINT Service: локальные файлы и веб-поиск DuckDuckGo. */
export function ExtraFindings({ findings }: { findings: OsintFinding[] | undefined }) {
  const { t } = useTranslation();
  const local = (findings ?? []).filter((f) => f.module === 'local.files');
  const archive = (findings ?? []).filter((f) => f.module === 'archive.urx');
  const web = (findings ?? []).filter((f) => f.module === 'web.cascade' || f.module === 'web.social');
  const publicApi=(findings??[]).filter(f=>f.module==='public.apis');
  if (!local.length && !web.length && !archive.length && !publicApi.length) return null;
  return (
    <>
      {!!publicApi.length&&<><h3 className="sub">{t('agentTools.publicSources')}</h3><ul className="mentions">{publicApi.map((f,i)=>{const v=(f.value??{}) as Record<string,unknown>;const records=Array.isArray(v.records)?v.records as {data?:string}[]:[];const text=f.attribute==='dns.public'?records.map(r=>r.data).filter(Boolean).join(' · ')||t('osint.none'):f.attribute==='archive.public'?String(v.timestamp??''):f.attribute==='profile.public'?[v.username,v.name,v.bio].filter(Boolean).join(' · '):[v.title,v.snippet].filter(Boolean).join(' · ');const href=safeUrl(f.url);return <li key={i}>{href?<a href={href} target="_blank" rel="noopener noreferrer nofollow">{f.source}</a>:<strong>{f.source}</strong>}<div className="pre wrap">{text}</div><p className="note">{f.evidence} · {f.observed_at}</p></li>;})}</ul></>}
      {archive.length > 0 && (
        <>
          <h3 className="sub">{t('osint.archive')} · {archive.length}</h3>
          <ul className="mentions">
            {archive.slice(0, 100).map((f, i) => {
              const href = safeUrl(f.url);
              return <li key={i}>{href ? <a className="mono wrap" href={href} target="_blank" rel="noopener noreferrer nofollow">{String(f.value)}</a> : <span className="mono wrap">{String(f.value)}</span>}</li>;
            })}
          </ul>
          {archive.length > 100 && <p className="note">{t('osint.more', { n: archive.length - 100 })}</p>}
          <p className="note">{t('osint.archiveNote')}</p>
        </>
      )}
      {local.length > 0 && (
        <>
          <h3 className="sub">{t('osint.localFiles')} · {local.length}</h3>
          <ul className="mentions">
            {local.slice(0, 50).map((f, i) => (
              <li key={i}><span className="mono wrap">{String(f.value)}</span><div className="dim mono wrap">{f.source}</div></li>
            ))}
          </ul>
          {local.length > 50 && <p className="note">{t('osint.more', { n: local.length - 50 })}</p>}
          <p className="note">{t('osint.localNote')}</p>
        </>
      )}
      {web.length > 0 && (
        <>
          <h3 className="sub">{t('osint.webSearch')} · {web.length}</h3>
          <ul className="mentions">
            {web.slice(0, 50).map((f, i) => {
              const href = safeUrl(f.url);
              return (
                <li key={i}>
                  {href ? <a href={href} target="_blank" rel="noopener noreferrer nofollow">{String(f.value)}</a> : <span>{String(f.value)}</span>}
                  <span className="dim"> · {f.source}</span> <span className="tag">{t('osint.unverified')}</span>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </>
  );
}

export function IndicatorOsintPanel({ type, value, osint, canCheck }: { type: IndicatorType; value: string; osint: PhoneOsint | null | undefined; canCheck: boolean }) {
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
  const mentions = (men?.findings ?? []).filter((f) => f.module!=='public.apis' && f.attribute.startsWith('mention.') && !f.attribute.endsWith('_scope'));
  // Поисковик не вернул ничего ни на один запрос — «не найдено» тогда ничего не значит.
  const scope = [...(men?.coverage??[]),...(men?.findings??[])].find((f) => f.attribute.endsWith('_search_scope') && !f.attribute.includes('telegram'))?.value as
    { queries_planned?: number; queries_with_results?: number; queries_failed?: number } | undefined;
  // Сайт и ссылка: только история в веб-архивах (urx), без «упоминаний».
  const site = type === 'domain' || type === 'url';
  const emailValid = pick(off?.findings, 'email.valid');
  const disposable = pick(off?.findings, 'email.disposable');
  const mx = pick(off?.findings, 'mail.mx') as { host?: string }[] | undefined;
  const provider = pick(off?.findings, 'mail.provider') as string[] | undefined;
  const blind = !!scope && (scope.queries_planned ?? 0) > 0 && (scope.queries_with_results ?? 0) === 0;
  const dash = <span className="dim">{t('an.unknown')}</span>;

  const check = async () => {
    setChecking(true);
    // Даже при ошибке офлайн-сведения могли обновиться — перечитываем страницу в любом случае.
    try { await post('/indicator/osint', { type, value }); toast.show(t('osint.started')); } catch (err) { toast.error(err); } finally { await qc.invalidateQueries(); setChecking(false); }
  };

  return (
    <Panel title={t('osint.title_' + type)} right={mentions.length ? <span className="tag hit">{t('osint.found', { n: mentions.length })}</span> : undefined} flush={false}>
      {type === 'name' ? <p className="dim" style={{ marginTop: 0 }}>{t('osint.nameNoAnalyze')}</p>
        : type === 'domain' || type === 'url' ? <p className="dim" style={{ marginTop: 0 }}>{t('osint.archiveOnly')}</p>
        : type === 'email' ? (off ? (
        <dl className="facts">
          <dt>{t('osint.emailValid')}</dt><dd>{emailValid === true ? t('osint.yes') : emailValid === false ? <span className="tag hit">{t('osint.invalid')}</span> : dash}</dd>
          <dt>{t('osint.disposable')}</dt><dd>{disposable === true ? <span className="tag hit">{t('osint.disposableYes')}</span> : disposable === false ? t('osint.no') : dash}</dd>
          <dt>{t('osint.mx')}</dt><dd className="mono wrap">{mx?.length ? mx.map((m) => m.host).filter(Boolean).slice(0, 3).join(', ') : off.findings.length ? <span className="tag hit">{t('osint.noMx')}</span> : dash}</dd>
          {provider?.length ? <><dt>{t('osint.provider2')}</dt><dd>{provider.join(', ')}</dd></> : null}
        </dl>
      ) : <p className="dim" style={{ marginTop: 0 }}>{t('osint.notAnalyzed')}</p>) : off ? (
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

      {!site && <h3 className="sub">{t('osint.mentions')}</h3>}
      {osint?.mentions_pending && <p><span className="tag hit">{t('osint.pending')}</span></p>}
      {osint?.mentions_error && <p className="note">{t('osint.failed', { why: osint.mentions_error })}</p>}
      {site ? (!men && <p className="dim">{t('osint.archiveNotChecked')}</p>) : !men ? <p className="dim">{t('osint.noSearch')}</p> : mentions.length ? (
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
      <ExtraFindings findings={men?.findings} />
      {men && compactErrors(men.errors).map((e) => <p className="note" key={e}>{e}</p>)}
      {men && <p className="note">{t('osint.searched', { who: osint?.mentions_by ?? '—', when: osint?.mentions_at })}</p>}
      {!site && <p className="note">{t('osint.caution')}</p>}
      {canCheck && (
        <>
          <div className="actions"><button className="ghost" disabled={checking || !!osint?.mentions_pending} onClick={() => void check()}>{checking ? t('osint.checking') : t('osint.check')}</button></div>
          <p className="note">{t('osint.checkHint_' + type)}</p>
        </>
      )}
    </Panel>
  );
}
