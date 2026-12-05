import { can } from '../permissions';
import { lazy, Suspense, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, post } from '../api';
import { useAuth } from '../auth';
import { useToast } from '../toast';
import type { GraphData, IndicatorPage as IndicatorData, IndicatorType } from '../types';
import { Empty, ErrorPanel, IndicatorLink, Loading, Panel, StatusTag, Table, TypeTag } from '../ui';
import { IndicatorOsintPanel, OSINT_TYPES } from '../IndicatorOsint';
import { UsernamePanel } from '../UsernameOsint';
import { UsernameCandidatesPanel } from '../UsernameCandidates';
import { sourceLabel } from './Findings';
import { around, incidentPath, indicatorNodeId } from '../util';

const GraphView = lazy(() => import('../GraphView'));

export function IndicatorPage() {
  const params = useParams();
  const type = (params.type ?? '') as IndicatorType;
  const value = params['*'] ?? ''; // значение может содержать «/» (ссылки), поэтому берём хвост адреса
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { user } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const [checking, setChecking] = useState(false);
  const page = useQuery({
    queryKey: ['indicator', type, value],
    queryFn: () => get<IndicatorData>(`/indicator?type=${encodeURIComponent(type)}&value=${encodeURIComponent(value)}`),
    // Пока идёт фоновый поиск упоминаний, перечитываем страницу.
    refetchInterval: (q) => (q.state.data?.osint?.mentions_pending || q.state.data?.username_osint?.pending ? 5000 : false),
  });
  const graph = useQuery({ queryKey: ['graph'], queryFn: () => get<GraphData>('/graph') });

  if (page.error) return <ErrorPanel error={page.error} />;
  if (!page.data) return <Loading />;
  const d = page.data;
  const nodeId = indicatorNodeId(type, value);
  const e = d.enrichment;
  const check = async () => {
    setChecking(true);
    try { await post('/indicator/enrich', { type, value }); await qc.invalidateQueries(); } catch (err) { toast.error(err); } finally { setChecking(false); }
  };
  const or = (v: string | null | undefined) => v || <span className="dim">{t('an.unknown')}</span>;

  return (
    <div>
      <div className="crumb">{t('ind.crumb')} / {t('type.' + type, type).toUpperCase()}</div>
      <div className="head">
        <h1 className="mono wrap">{d.indicator.value}</h1>
        <TypeTag type={type} />
        {d.incidents.length > 1 && <span className="tag hit">{t('ind.inMany', { n: d.incidents.length })}</span>}
      </div>
      <div className="grid g2">
        <div className="grid">
          <Panel title={t('ind.seenIn')} right={d.incidents.length}>
            <div className="matches">
            <Table heads={['#', t('common.title'), t('common.statusCol'), t('common.created')]}>
              {d.incidents.map((i) => (
                <tr key={i.id} className="click" onClick={() => navigate(incidentPath(i.id))}>
                  <td className="mono dim">{i.id}</td>
                  <td className="wrap"><Link to={incidentPath(i.id)} onClick={(e) => e.stopPropagation()}>{i.title}</Link></td>
                  <td><StatusTag status={i.status} /></td>
                  <td className="mono dim">{i.created_at}</td>
                </tr>
              ))}
            </Table>
            </div>
          </Panel>
          <Panel title={t('ind.together')} right={d.related.length}>
            {d.related.length ? (
              <Table heads={[t('common.typeCol'), t('common.value'), { text: t('ind.shared'), num: true }]}>
                {d.related.map((r) => (
                  <tr key={r.type + r.value}>
                    <td><TypeTag type={r.type} /></td>
                    <td><IndicatorLink type={r.type} value={r.value} /></td>
                    <td className="num">{r.incidents}</td>
                  </tr>
                ))}
              </Table>
            ) : <Empty>{t('ind.noRelated')}</Empty>}
          </Panel>
          {d.indicator.host && (
            <Panel title={`${t('an.domain')} · ${d.indicator.host}`} flush={false}>
              {e ? (
                <>
                  <dl className="facts">
                    <dt>{t('an.registered')}</dt>
                    <dd>{e.registered ? <>{e.registered} · {t('an.age', { n: e.age_days })}{e.age_days != null && e.age_days < 30 && <> <span className="tag hit">{t('an.young')}</span></>}</> : or(null)}</dd>
                    <dt>{t('an.expires')}</dt><dd>{or(e.expires)}</dd>
                    <dt>{t('an.registrar')}</dt><dd>{or(e.registrar)}</dd>
                    <dt>{t('an.nameservers')}</dt><dd className="mono wrap">{or(e.nameservers.join(', '))}</dd>
                    <dt>{t('an.addresses')}</dt><dd className="mono wrap">{or(e.addresses.join(', '))}</dd>
                  </dl>
                  {e.notes.map((n) => <p className="note" key={n}>{n}</p>)}
                  <p className="note">{t('an.fetched', { who: e.fetched_by ?? '—', when: e.fetched_at })}</p>
                </>
              ) : <p className="dim" style={{ marginTop: 0 }}>{t('an.notChecked')}</p>}
              {can(user, 'osint.run') && (
                <>
                  <div className="actions"><button className="ghost" disabled={checking} onClick={() => void check()}>{checking ? t('an.checking') : e ? t('an.recheck') : t('an.check')}</button></div>
                  <p className="note">{t('an.checkHint')}</p>
                </>
              )}
            </Panel>
          )}
          {!!d.sightings?.length && (
            <Panel title={t('find.sightings')} right={d.sightings.length} flush={false}>
              <ul className="mentions">
                {d.sightings.map((s) => (
                  <li key={s.id}>
                    <b>{sourceLabel(t, s.source)}</b> <span className="dim mono">· {s.last_seen} UTC · {t('find.seen', { n: s.seen })}</span>
                    {s.url && <> · <a href={s.url} target="_blank" rel="noopener noreferrer nofollow">{t('find.open')}</a></>}
                    {s.context && <div className="note">{s.context}</div>}
                  </li>
                ))}
              </ul>
            </Panel>
          )}
          {(type === 'name' || type === 'username') && <UsernameCandidatesPanel type={type} value={d.indicator.value} canCheck={can(user, 'osint.run')} />}
          {can(user, 'osint.view') && type === 'username' && <UsernamePanel value={d.indicator.value} data={d.username_osint} canCheck={can(user, 'osint.run')} />}
          {can(user, 'osint.view') && OSINT_TYPES.includes(type) && <IndicatorOsintPanel type={type} value={d.indicator.value} osint={d.osint} canCheck={can(user, 'osint.run')} />}
          <Panel title={t('ind.hash')} flush={false}><div className="mono wrap dim">{d.indicator.sha256}</div></Panel>
        </div>
        <Panel title={t('inc.neighborhood')} right={<Link to="/graph">{t('inc.wholeGraph')} →</Link>}>
          {graph.data
            ? <Suspense fallback={<div className="viz mid"><Loading /></div>}><GraphView key={nodeId} data={around(graph.data, nodeId, 2)} size="mid" focus={nodeId} /></Suspense>
            : <div className="viz mid"><Loading /></div>}
        </Panel>
      </div>
    </div>
  );
}
