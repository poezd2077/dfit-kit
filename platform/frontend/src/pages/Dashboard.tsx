import { can } from '../permissions';
import { lazy, Suspense } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { get } from '../api';
import { useAuth } from '../auth';
import type { GraphData, IncidentRow, RequestRow, Service, Stats } from '../types';
import { Empty, ErrorPanel, IndicatorLink, LinksBadge, Loading, PageHead, Panel, RequestTag, ServiceTag, StatusTag, Table, TypeTag } from '../ui';
import { incidentPath, TYPE_COLORS } from '../util';

const GraphView = lazy(() => import('../GraphView'));

function Stat({ k, v, s }: { k: string; v: string | number; s: string }) {
  return <div className="stat"><div className="k">{k}</div><div className="v">{v}</div><div className="s">{s}</div></div>;
}

export function DashboardPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const navigate = useNavigate();
  const admin = can(user, 'services.view');
  const staff = can(user, 'networks.view');
  const stats = useQuery({ queryKey: ['stats'], queryFn: () => get<Stats>('/stats') });
  const incidents = useQuery({ queryKey: ['incidents'], queryFn: () => get<{ incidents: IncidentRow[] }>('/incidents'), enabled: can(user, 'incidents.view') });
  const graph = useQuery({ queryKey: ['graph'], queryFn: () => get<GraphData>('/graph'), enabled: staff });
  const services = useQuery({ queryKey: ['services'], queryFn: () => get<{ services: Service[] }>('/services'), enabled: admin });
  const requests = useQuery({ queryKey: ['requests'], queryFn: () => get<{ requests: RequestRow[] }>('/requests'), enabled: !admin && can(user, 'requests.view') });

  const failed = stats.error ?? incidents.error;
  if (failed) return <ErrorPanel error={failed} />;
  if (!stats.data || (can(user, 'incidents.view') && !incidents.data)) return <Loading />;
  const st = stats.data;
  const recent = incidents.data?.incidents.slice(0, 8) ?? [];
  const svcNote = !st.services ? t('dash.svcNone') : st.services_up === st.services ? t('dash.svcAll') : t('dash.svcSome');
  const pie = st.by_type.map((x) => ({ ...x, name: t('type.' + x.type) }));
  const maxTop = Math.max(1, ...st.top_indicators.map((x) => x.incidents));

  return (
    <div className="dashboard-page">
      <PageHead title={t('shell.overview')} extra={can(user, 'incidents.create') ? <Link className="button-link" to="/incidents?create=1">+ {t('shell.newIncident')}</Link> : undefined} />
      <p className="page-intro">{t('shell.overviewNote')}</p>
      <div className="stats">
        <Stat k={t('dash.incidents')} v={st.incidents} s={t('dash.openCount', { n: st.open })} />
        <Stat k={t('dash.indicators')} v={st.indicators} s={t('dash.unique')} />
        <Stat k={t('dash.links')} v={st.links} s={t('dash.pairs')} />
        {admin
          ? <Stat k={t('dash.services')} v={`${st.services_up}/${st.services}`} s={svcNote} />
          : <Stat k={t('dash.requests')} v={st.pending_requests} s={staff ? t('dash.reqWaiting') : t('dash.reqMine')} />}
      </div>
      <div className="grid g23">
        <div className="grid">
          {can(user, 'incidents.view') && <Panel title={t('dash.recent')} right={<Link to="/incidents">{t('common.all')} →</Link>}>
            {recent.length ? (
              <Table heads={['#', t('common.title'), t('common.statusCol'), { text: t('inc.links'), num: true }]}>
                {recent.map((i) => (
                  <tr key={i.id} className="click" onClick={() => navigate(incidentPath(i.id))}>
                    <td className="mono dim">{i.id}</td>
                    <td className="wrap"><Link to={incidentPath(i.id)} onClick={(e) => e.stopPropagation()}>{i.title}</Link></td>
                    <td><StatusTag status={i.status} /></td>
                    <td className="num"><LinksBadge n={i.match_count} /></td>
                  </tr>
                ))}
              </Table>
            ) : <Empty>{t('dash.noIncidents')}</Empty>}
          </Panel>}

          {staff && <Panel title={t('dash.top')}>
            {st.top_indicators.length ? (
              <div className="bars">
                {st.top_indicators.map((x) => (
                  <div className="bar-row" key={x.type + x.value}>
                    <TypeTag type={x.type} />
                    <IndicatorLink type={x.type} value={x.value} />
                    <span className="bar-track" aria-hidden="true"><i style={{ width: `${(x.incidents / maxTop) * 100}%`, background: TYPE_COLORS[x.type] }} /></span>
                    <span className="mono">{x.incidents}</span>
                  </div>
                ))}
              </div>
            ) : <Empty>{t('dash.topEmpty')}</Empty>}
          </Panel>}

          {admin ? (
            <Panel title={t('dash.services')} right={<Link to="/services">{t('dash.registry')} →</Link>}>
              {services.data?.services.length ? (
                <Table heads={[t('svcs.service'), t('svcs.address'), t('common.state')]}>
                  {services.data.services.map((s) => (
                    <tr key={s.id}>
                      <td><span className={'dot ' + s.status} />{s.name}</td>
                      <td className="mono dim">{s.url}</td>
                      <td><ServiceTag status={s.status} /></td>
                    </tr>
                  ))}
                </Table>
              ) : <Empty>{t('dash.servicesEmpty')}</Empty>}
            </Panel>
          ) : can(user, 'requests.view') ? (
            <Panel title={staff ? t('dash.requests') : t('dash.myRequests')} right={<Link to="/requests">{t('common.all')} →</Link>}>
              {requests.data?.requests.length ? (
                <Table heads={['#', t('reqs.request'), t('common.state')]}>
                  {requests.data.requests.slice(0, 6).map((r) => (
                    <tr key={r.id} className="click" onClick={() => navigate('/requests')}>
                      <td className="mono dim">{r.id}</td>
                      <td className="wrap">{r.title}</td>
                      <td><RequestTag status={r.status} /></td>
                    </tr>
                  ))}
                </Table>
              ) : <Empty>{staff ? t('dash.noRequests') : <>{t('dash.noMyRequests')} <Link to="/requests">{t('dash.submit')}</Link></>}</Empty>}
            </Panel>
          ) : null}
        </div>

        <div className="grid">
          {staff && <Panel title={t('dash.visualizer')} right={<Link to="/graph">{t('dash.fullscreen')} →</Link>}>
            {graph.data
              ? <Suspense fallback={<div className="viz mid"><Loading /></div>}><GraphView data={graph.data} size="mid" /></Suspense>
              : <div className="viz mid"><Loading /></div>}
          </Panel>}
          <Panel title={t('dash.byType')}>
            {pie.length ? (
              <div className="pie">
                <div className="pie-chart">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={pie} dataKey="count" nameKey="name" innerRadius="58%" outerRadius="92%" stroke="#000" strokeWidth={2} isAnimationActive={false}>
                        {pie.map((x) => <Cell key={x.type} fill={TYPE_COLORS[x.type]} />)}
                      </Pie>
                      <Tooltip contentStyle={{ background: '#070708', border: '1px solid #3a3a40', borderRadius: 0, fontSize: 12 }}
                        itemStyle={{ color: '#ececec' }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <ul className="pie-legend">
                  {pie.map((x) => (
                    <li key={x.type}><i style={{ background: TYPE_COLORS[x.type] }} />{x.name}<span className="mono">{x.count}</span></li>
                  ))}
                </ul>
              </div>
            ) : <Empty>{t('inc.noIndicators')}</Empty>}
          </Panel>
        </div>
      </div>
    </div>
  );
}
