import SpecialistAgent from '../SpecialistAgent';
import { can } from '../permissions';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { download, get } from '../api';
import { useAuth } from '../auth';
import { useToast } from '../toast';
import InstructionTemplates from '../InstructionTemplates';
import GraphMode from '../GraphMode';
import type { NetworkDetail } from '../types';
import { ErrorPanel, IndicatorLink, Loading, Panel, StatusTag, Table, TypeTag } from '../ui';
import { incidentPath, isStaff, networkColor, percent } from '../util';

export default function NetworkPage() {
  const { id = '' } = useParams();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const { user } = useAuth();
  const toast = useToast();
  const { data, error } = useQuery({ queryKey: ['network', id], queryFn: () => get<NetworkDetail>('/networks/' + id) });
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;
  const { network: net, incidents, indicators, graph, source, summary } = data;
  const scored = source === 'graph-service';
  return (
    <div>
      <div className="crumb"><Link to="/networks">{t('net.crumb')}</Link> / #{net.id}</div>
      <div className="head">
        <h1 className="wrap"><span className="net-dot" style={{ background: networkColor(net.id) }} />{net.title}</h1>
        <span className="tag hit">{t('net.incidents')}: {net.incidents}</span>
        <span className="tag open">{t('net.open')}: {net.open}</span>
        {can(user, 'reports.export') && (
          <span className="head-actions">
            <button className="ghost" onClick={() => void download(`/networks/${id}/report.pdf`, `network-${id}.pdf`).catch(toast.error)}>{t('cases.pdf')}</button>
          </span>
        )}
      </div>
      <p className="note" style={{ margin: '0 0 12px' }}>{scored ? t('net.byEngine') : t('net.byCore')}</p>
      {summary && (
        <Panel title={t('an.summary')} flush={false}>
          <p style={{ margin: 0 }}>{summary}</p>
          <p className="note">{t('an.summaryNote')}</p>
        </Panel>
      )}
      <div className="grid g2" style={{ marginTop: summary ? 12 : 0 }}>
        <div className="grid">
          {can(user,'specialists.network') && <SpecialistAgent key={'network-agent-'+net.id} topic="network" targetId={net.id} records={incidents.map(i=>({id:i.id,label:i.title}))}/>}
          {isStaff(user?.role) && !user?.must_enroll_2fa && <InstructionTemplates key={net.id} context="network" id={net.id} />}
          <Panel title={t('net.indicators')} right={indicators.length}>
            <Table heads={[t('common.typeCol'), t('common.value'), { text: t('net.incidents'), num: true },
              ...(scored ? [{ text: t('net.weight'), num: true }] : [])]}>
              {indicators.map((i) => (
                <tr key={i.type + i.value}>
                  <td><TypeTag type={i.type} /></td>
                  <td><IndicatorLink type={i.type} value={i.value} />{i.bridge && <> <span className="tag hit">{t('net.isBridge')}</span></>}</td>
                  <td className="num">{i.degree}</td>
                  {scored && (
                    <td className="num">
                      <span className="weight" title={t('net.weightHint')}>
                        <span className="bar"><i style={{ width: percent(i.betweenness) + '%' }} /></span>
                        <span className="mono">{percent(i.betweenness)}%</span>
                      </span>
                    </td>
                  )}
                </tr>
              ))}
            </Table>
            {scored && <p className="note pad">{t('net.weightHint')}</p>}
          </Panel>
          <Panel title={t('net.members')} right={incidents.length}>
            <div className="matches">
              <Table heads={['#', t('common.title'), t('common.statusCol'), t('common.created')]}>
                {incidents.map((i) => (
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
        </div>
        <Panel title={t('net.graph')} right={<Link to={'/graph?net=' + net.id}>{t('graphTime.open')} →</Link>}>
          <GraphMode key={id} data={graph} size="mid" />
          {graph.truncated && <div className="note" role="status">{t('graph.truncated')}</div>}
        </Panel>
      </div>
    </div>
  );
}
