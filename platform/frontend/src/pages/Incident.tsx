import {ScheduleCreator} from '../Schedules';
import SpecialistAgent from '../SpecialistAgent';
import IncidentAgent from '../IncidentAgent';
import { can } from '../permissions';
import { lazy, Suspense, useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { del, download, get, patch, post } from '../api';
import RecordAssignment from '../RecordAssignment';
import EvidenceArchive from '../EvidenceArchive';
import FaceRedaction from '../FaceRedaction';
import OcrPanel from '../OcrPanel';
import SemanticSearch from '../SemanticSearch';
import ComplaintAnalysis from '../ComplaintAnalysis';
import InstructionTemplates from '../InstructionTemplates';
import { CasePanel, MergeForm, Timeline } from '../CaseTools';
import { useAuth } from '../auth';
import { useToast } from '../toast';
import type { GraphData, IncidentDetail, IndicatorType } from '../types';
import { Empty, ErrorPanel, IndicatorLink, Loading, Panel, StatusTag, Table, TypeTag } from '../ui';
import { around, incidentNodeId, incidentPath, INDICATOR_TYPES, FINANCIAL_TYPES, networkPath, percent } from '../util';

const GraphView = lazy(() => import('../GraphView'));

export function IncidentPage() {
  const { id = '' } = useParams();
  const { t } = useTranslation();
  const { user } = useAuth();
  const toast = useToast();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const staff = can(user, 'data.personal');
  const detail = useQuery({ queryKey: ['incident', id], queryFn: () => get<IncidentDetail>('/incidents/' + id) });
  const graph = useQuery({ queryKey: ['graph'], queryFn: () => get<GraphData>('/graph'), enabled: can(user, 'networks.view') });
  const [editing, setEditing] = useState(false);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [newType, setNewType] = useState<IndicatorType>('phone');
  const [newValue, setNewValue] = useState('');

  if (detail.error) return <ErrorPanel error={detail.error} />;
  if (!detail.data) return <Loading />;
  const { incident: inc, indicators, matches, matches_source: source, network, timeline, threat } = detail.data;

  const run = async (fn: () => Promise<unknown>) => {
    try { await fn(); await qc.invalidateQueries(); } catch (e) { toast.error(e); }
  };
  const save = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => { await patch('/incidents/' + id, { title, description }); setEditing(false); });
  };
  const addIndicator = (e: FormEvent) => {
    e.preventDefault();
    void run(async () => { await post(`/incidents/${id}/indicators`, { type: newType, value: newValue }); setNewValue(''); });
  };
  const remove = () => {
    if (!window.confirm(t('inc.confirmDelete', { id }))) return;
    void run(async () => {
      await del('/incidents/' + id);
      toast.show(t('inc.deleted', { id }));
      navigate('/incidents');
    });
  };
  const comment = async (body: string) => {
    try { await post(`/incidents/${id}/comments`, { body }); await qc.invalidateQueries(); } catch (e) { toast.error(e); throw e; }
  };
  const merge = (into: number) => void run(async () => {
    await post(`/incidents/${id}/merge`, { into });
    toast.show(t('cases.merged', { id, into }));
    navigate(incidentPath(into));
  });
  const nodeId = incidentNodeId(id);

  return (
    <div>
      <div className="crumb"><Link to="/incidents">{t('inc.crumb')}</Link> / #{inc.id}</div>
      <div className="head">
        <h1 className="wrap">{inc.title}</h1>
        <StatusTag status={inc.status} />
        <span className="dim mono">{inc.created_at} UTC · {inc.created_by}</span>
        {inc.request_id != null && <Link className="tag" to="/requests">{t('inc.byRequest', { id: inc.request_id })}</Link>}
        {inc.merged_into != null && <Link className="tag" to={incidentPath(inc.merged_into)}>{t('cases.mergedInto', { id: inc.merged_into })}</Link>}
        {network && (staff
          ? <Link className="tag hit" to={networkPath(network.id)}>{t('net.inNetwork', { id: network.id, n: network.incidents })}</Link>
          : <span className="tag hit">{t('net.inNetwork', { id: network.id, n: network.incidents })}</span>)}
        {staff && (
          <span className="head-actions">
            {can(user, 'reports.export') && <button className="ghost" onClick={() => void download(`/incidents/${id}/report.pdf`, `incident-${id}.pdf`).catch(toast.error)}>{t('cases.pdf')}</button>}
            {can(user, 'incidents.edit') && <button className="ghost" onClick={() => { setTitle(inc.title); setDescription(inc.description); setEditing(true); }}>{t('common.edit')}</button>}
            {can(user, 'incidents.edit') && <button className="ghost" onClick={() => void run(() => patch('/incidents/' + id, { status: inc.status === 'open' ? 'closed' : 'open' }))}>
              {inc.status === 'open' ? t('inc.close') : t('inc.reopen')}
            </button>}
            {can(user, 'incidents.delete') && <button className="ghost danger" onClick={remove}>{t('common.delete')}</button>}
          </span>
        )}
      </div>
      {detail.data.restricted && <p className="note restricted">{t('sec.restricted')}</p>}
      <div className="grid g2">
        <div className="grid">
          {staff && <Panel title={t('common.description')} flush={false}>
            {editing ? (
              <form onSubmit={save}>
                <label htmlFor="et">{t('common.title')}</label>
                <input id="et" required maxLength={200} autoFocus value={title} onChange={(e) => setTitle(e.target.value)} />
                <label htmlFor="ed">{t('common.description')}</label>
                <textarea id="ed" value={description} onChange={(e) => setDescription(e.target.value)} />
                <div className="actions">
                  <button>{t('common.save')}</button>
                  <button type="button" className="ghost" onClick={() => setEditing(false)}>{t('common.cancel')}</button>
                </div>
              </form>
            ) : (
              <div className="wrap pre">{inc.description || <span className="dim">{t('common.noDescription')}</span>}</div>
            )}
          </Panel>}
          {staff && !user?.must_enroll_2fa && <InstructionTemplates key={'instructions-'+inc.id} context="incident" id={inc.id} />}
          {can(user, 'semantic.use') && <SemanticSearch key={inc.id+':'+inc.title+':'+inc.description} id={inc.id} />}
          {can(user,'specialists.report') && <SpecialistAgent key={'report-agent-'+inc.id} topic="report" targetId={inc.id} records={[{id:inc.id,label:inc.title}]}/>}
          {can(user, 'agent.use') && <IncidentAgent key={'agent-'+inc.id+':'+inc.title+':'+inc.description+':'+indicators.length} id={inc.id} />}
          {can(user, 'ai.use') && <ComplaintAnalysis key={'analysis-'+inc.id} id={inc.id} title={inc.title} description={inc.description} indicators={indicators} />}
          {can(user, 'ocr.use') && <OcrPanel key={'ocr-'+inc.id} id={inc.id} description={inc.description} />}
          {can(user, 'faces.use') && <FaceRedaction key={'faces-'+inc.id} id={inc.id} />}
          {can(user, 'evidence.view') && <EvidenceArchive key={'evidence-'+inc.id} id={inc.id} description={inc.description} />}
          <RecordAssignment key={'assignment-'+inc.id} id={inc.id} kind="incidents" assignee={inc.assignee_id??inc.assignee?.id??null} department={inc.department_id??null}/>
          <CasePanel key={inc.id + inc.tags.join()} inc={inc} staff={can(user, 'incidents.edit')} onPatch={(body) => void run(() => patch('/incidents/' + id, body))} />
          <Panel title={t('inc.indicators')} right={indicators.length}>
            {indicators.length ? (
              <Table heads={can(user, 'indicators.manage') ? [t('common.typeCol'), t('common.value'), 'SHA-256', ''] : [t('common.typeCol'), t('common.value'), 'SHA-256']}>
                {indicators.map((i) => (
                  <tr key={i.id}>
                    <td><TypeTag type={i.type} /></td>
                    <td>{can(user, 'indicators.view') ? <IndicatorLink type={i.type} value={i.value} /> : <span className="mono wrap">{i.value}</span>}{["phone","email","name","domain","url"].includes(i.type)&&<ScheduleCreator kind="osint_mentions" indicatorId={i.id}/>}</td>
                    <td className="mono dim" title={i.sha256}>{i.sha256 ? i.sha256.slice(0, 12) + '…' : '—'}</td>
                    {can(user, 'indicators.manage') && (
                      <td className="num">
                        <button className="ghost" aria-label={t('inc.removeIndicator', { value: i.value })}
                          onClick={() => void run(() => del(`/incidents/${id}/indicators/${i.id}`))}>✕</button>
                      </td>
                    )}
                  </tr>
                ))}
              </Table>
            ) : <Empty>{t('inc.noIndicators')}</Empty>}
            {can(user, 'indicators.manage') && (
              <form className="inline-form" onSubmit={addIndicator}>
                <div className="row">
                  <div className="fit">
                    <select aria-label={t('form.indicatorType')} value={newType} onChange={(e) => setNewType(e.target.value as IndicatorType)}>
                      {INDICATOR_TYPES.map((k) => <option key={k} value={k}>{t('type.' + k)}</option>)}
                    </select>
                  </div>
                  <input aria-label={t('form.indicatorValue')} placeholder={FINANCIAL_TYPES.includes(newType) ? t('financial.' + newType) : '+7 777 123 45 67'} required value={newValue} onChange={(e) => setNewValue(e.target.value)} />
                  <button className="fit">{t('inc.addIndicator')}</button>
                </div>
                {FINANCIAL_TYPES.includes(newType) && <p className="note">{t('financial.note')}</p>}
              </form>
            )}
          </Panel>
        </div>
        <div className="grid">
          {threat && (
            <Panel title={t('an.threat')} right={<span className={'tag threat-' + threat.level}>{t('an.level.' + threat.level)} · {threat.score}</span>}>
              <div className="threat">
                <div className="meter" role="img" aria-label={`${t('an.threat')}: ${threat.score} / 100`}><i className={'threat-' + threat.level} style={{ width: threat.score + '%' }} /></div>
                {threat.reasons.length ? (
                  <ul>{threat.reasons.map((r, n) => <li key={n}><span className="mono dim">{r.points ? '+' + r.points : '·'}</span> {r.text}</li>)}</ul>
                ) : staff ? <p className="dim">{t('an.noReasons')}</p> : null}
                <p className="note">{t('an.threatNote')}</p>
              </div>
            </Panel>
          )}
          <Panel title={t('inc.matches')} right={staff ? matches.length : detail.data.match_count ?? 0}>
            <div className="matches">
            {matches.length ? matches.map((m) => (
              <div className="match" key={m.incident_id}>
                <Link to={incidentPath(m.incident_id)}>#{m.incident_id} · {m.title}</Link>
                <span className="bar" title={t('inc.confidence')}><i style={{ width: percent(m.confidence) + '%' }} /></span>
                <span className="mono">{percent(m.confidence)}%</span>
                {m.shared.map((s, n) => (
                  <div className="dim" key={n}>
                    {t('reason.' + s.reason, s.reason)}: <IndicatorLink type={s.type} value={s.value} />
                    {s.matched && s.matched !== s.value && <> ↔ <span className="mono">{s.matched}</span></>}
                  </div>
                ))}
              </div>
            )) : <Empty>{staff || !detail.data.match_count ? t('inc.noMatches') : t('sec.matchCount', { n: detail.data.match_count })}</Empty>}
            </div>
            {staff && <p className="note pad">{t('inc.matchNote')} {source === 'search-service' ? t('inc.bySearch') : t('inc.byCore')}</p>}
          </Panel>
          {can(user, 'networks.view') && <Panel title={t('inc.neighborhood')} right={<Link to="/graph">{t('inc.wholeGraph')} →</Link>}>
            {graph.data
              ? <Suspense fallback={<div className="viz small"><Loading /></div>}><GraphView key={id} data={around(graph.data, nodeId, 3)} size="small" focus={nodeId} /></Suspense>
              : <div className="viz small"><Loading /></div>}
          </Panel>}
          {staff && <Timeline events={timeline} staff={can(user, 'incidents.comment')} onComment={comment} />}
          {can(user, 'incidents.merge') && inc.merged_into == null && <MergeForm id={inc.id} onMerge={merge} />}
        </div>
      </div>
    </div>
  );
}
