import { lazy, Suspense } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get } from '../api';
import type { GraphData, IndicatorPage as IndicatorData, IndicatorType } from '../types';
import { Empty, ErrorPanel, IndicatorLink, Loading, Panel, StatusTag, Table, TypeTag } from '../ui';
import { around, incidentPath, indicatorNodeId } from '../util';

const GraphView = lazy(() => import('../GraphView'));

export function IndicatorPage() {
  const params = useParams();
  const type = (params.type ?? '') as IndicatorType;
  const value = params['*'] ?? ''; // значение может содержать «/» (ссылки), поэтому берём хвост адреса
  const { t } = useTranslation();
  const navigate = useNavigate();
  const page = useQuery({
    queryKey: ['indicator', type, value],
    queryFn: () => get<IndicatorData>(`/indicator?type=${encodeURIComponent(type)}&value=${encodeURIComponent(value)}`),
  });
  const graph = useQuery({ queryKey: ['graph'], queryFn: () => get<GraphData>('/graph') });

  if (page.error) return <ErrorPanel error={page.error} />;
  if (!page.data) return <Loading />;
  const d = page.data;
  const nodeId = indicatorNodeId(type, value);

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
