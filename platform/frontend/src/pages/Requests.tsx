import RecordAssignment from '../RecordAssignment';
import { can } from '../permissions';
import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, post } from '../api';
import { useAuth } from '../auth';
import { useToast } from '../toast';
import type { CaseInput, RequestRow } from '../types';
import { CaseForm, Dash, Empty, ErrorPanel, Loading, PageHead, Panel, RequestTag, Table, TypeTag } from '../ui';
import { incidentPath, isStaff } from '../util';

function PendingRequest({ r, staff }: { r: RequestRow; staff: boolean }) {
  const { user } = useAuth();
  const { t } = useTranslation();
  const toast = useToast();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [why, setWhy] = useState('');
  const [busy, setBusy] = useState(false);
  const act = async (fn: () => Promise<void>) => {
    setBusy(true);
    try { await fn(); await qc.invalidateQueries(); } catch (e) { toast.error(e); } finally { setBusy(false); }
  };
  const accept = () => act(async () => {
    const res = await post<{ incident_id: number }>(`/requests/${r.id}/accept`);
    toast.show(t('reqs.accepted', { id: r.id, incident: res.incident_id }));
    navigate(incidentPath(res.incident_id));
  });
  const reject = () => act(async () => {
    await post(`/requests/${r.id}/reject`, { comment: why });
    toast.show(t('reqs.rejected', { id: r.id }));
  });
  return (
    <div className="req">
      <div><span className="mono dim">#{r.id} · </span><b className="wrap">{r.title}</b> <RequestTag status={r.status} /></div>
      <div className="dim mono">{r.created_at} UTC · {r.author}</div>
      {r.description && <p className="wrap pre">{r.description}</p>}
      <div className="inds">
        {r.indicators.length
          ? r.indicators.map((i, n) => <div key={n}><TypeTag type={i.type} /> <span className="mono wrap">{i.value}</span></div>)
          : <Dash />}
      </div>
      {can(user,'requests.assign') && <RecordAssignment id={r.id} kind="requests" assignee={r.assignee_id??null} department={r.department_id??null}/>}
      {staff && (
        <div className="row" style={{ marginTop: 10 }}>
          {can(user, 'requests.accept') && <button className="fit" disabled={busy} onClick={() => void accept()}>{t('reqs.accept')}</button>}
          {can(user, 'requests.reject') && <input placeholder={t('reqs.rejectReason')} aria-label={t('reqs.rejectReason') + ' #' + r.id} maxLength={1000}
            value={why} onChange={(e) => setWhy(e.target.value)} />}
          {can(user, 'requests.reject') && <button className="ghost fit" disabled={busy} onClick={() => void reject()}>{t('reqs.reject')}</button>}
        </div>
      )}
    </div>
  );
}

export function RequestsPage() {
  const { t } = useTranslation();
  const { user } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const staff = isStaff(user?.role);
  const { data, error } = useQuery({ queryKey: ['requests'], queryFn: () => get<{ requests: RequestRow[] }>('/requests') });
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;
  const pending = data.requests.filter((r) => r.status === 'pending');
  const done = data.requests.filter((r) => r.status !== 'pending');

  const submit = async (body: CaseInput) => {
    try {
      const r = await post<{ request_id: number }>('/requests', body);
      toast.show(t('reqs.sent', { id: r.request_id }));
      await qc.invalidateQueries();
    } catch (e) { toast.error(e); throw e; }
  };

  return (
    <div>
      <PageHead title={staff ? t('reqs.title') : t('reqs.mine')} />
      <div className="grid g23">
        {can(user, 'requests.create') && <Panel title={t('reqs.submitTitle')} flush={false}>
          <p className="note" style={{ margin: '0 0 10px' }}>{t('reqs.hint')}</p>
          <CaseForm submitLabel={t('reqs.send')} onSubmit={submit} />
        </Panel>}
        <div className="grid">
          <Panel title={staff ? t('reqs.queue') : t('reqs.myQueue')} right={pending.length}>
            {pending.length
              ? pending.map((r) => <PendingRequest key={r.id} r={r} staff={staff} />)
              : <Empty>{staff ? t('reqs.queueEmpty') : t('reqs.myQueueEmpty')}</Empty>}
          </Panel>
          <Panel title={t('reqs.done')} right={done.length}>
            {done.length ? (
              <Table heads={['#', t('reqs.request'), t('reqs.result'), t('reqs.reviewer'), staff ? t('common.author') : t('reqs.comment')]}>
                {done.map((r) => (
                  <tr key={r.id}>
                    <td className="mono dim">{r.id}</td>
                    <td className="wrap">{r.title}</td>
                    <td>
                      <RequestTag status={r.status} />
                      {r.incident_id != null && <> <Link to={incidentPath(r.incident_id)}>{t('reqs.incident', { id: r.incident_id })}</Link></>}
                      {staff && r.comment && <div className="dim wrap">{r.comment}</div>}
                    </td>
                    <td className="dim">{r.reviewer ?? '—'}{r.reviewed_at ? ' · ' + r.reviewed_at : ''}</td>
                    <td className="dim wrap">{staff ? r.author : r.comment || '—'}</td>
                  </tr>
                ))}
              </Table>
            ) : <Empty>{t('reqs.doneEmpty')}</Empty>}
          </Panel>
        </div>
      </div>
    </div>
  );
}
