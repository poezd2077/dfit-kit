import ModelEvaluation from '../ModelEvaluation';
import SemanticSettings from '../SemanticSettings';
import { can } from '../permissions';
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, patch, post, put } from '../api';
import AiModelSettings from '../AiModelSettings';
import UserPermissions from '../UserPermissions';
import RoleManager from '../RoleManager';
import Departments, {UserDepartment} from '../Departments';
import { useAuth } from '../auth';
import { useToast } from '../toast';
import type { AuditCheck, AuditEntry, CollectorConfig, CollectorSettings, CustomRole, OsintSettings, Role, User } from '../types';
import { Dash, ErrorPanel, Loading, PageHead, Panel, ServiceTag, Table } from '../ui';

const ROLES: Role[] = ['admin', 'investigator', 'user'];

export function SettingsPage() {
 const {user}=useAuth();const {t}=useTranslation();
 return <div><PageHead title={t('settings.title')}/><p className="page-intro">{t('settings.note')}</p>
 <div className="settings-links"><button className="ghost" onClick={()=>document.getElementById('ai')?.scrollIntoView({behavior:'smooth'})}>{t('aiModels.title')}</button><button className="ghost" onClick={()=>document.getElementById('collection')?.scrollIntoView({behavior:'smooth'})}>{t('settings.collection')}</button></div>
 <div className="grid" id="ai">{can(user,'ai.manage')&&<><AiModelSettings/><SemanticSettings/></>}{can(user,'ai.evaluate')&&<ModelEvaluation/>}
 <div className="grid" id="collection">{can(user,'osint.configure')&&<OsintSettingsPanel/>}{can(user,'collector.view')&&<CollectorPanel/>}</div></div></div>;
}

const SOURCES = ['feeds', 'ct', 'dnstwist', 'telegram'] as const;
const lines = (v: string) => v.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

function CollectorPanel() {
  const { user } = useAuth();
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ['collector-settings'], queryFn: () => get<CollectorSettings>('/settings/collector'), refetchInterval: 15_000 });
  const [draft, setDraft] = useState<{ brands: string; keywords: string; channels: string } | null>(null);
  if (!data) return null;
  const c = data.config;
  const text = draft ?? { brands: c.brands.join('\n'), keywords: c.keywords.join(', '), channels: c.channels.join('\n') };
  const save = async (change: Partial<CollectorConfig>) => {
    try {
      await put('/settings/collector', { ...c, ...change });
      toast.show(t('osint.saved'));
      setDraft(null);
    } catch (e) { toast.error(e); }
    await qc.invalidateQueries({ queryKey: ['collector-settings'] });
  };
  const run = async (source: string) => {
    try { await post('/collector/run', { source }); toast.show(t('col.runStarted')); } catch (e) { toast.error(e); }
  };
  const h = data.health;
  return (
    <Panel title={t('col.title')} right={<ServiceTag status={data.service_up ? 'up' : 'down'} />} flush={false}>
      <fieldset style={{border:0,padding:0,margin:0,minWidth:0}} disabled={!can(user, 'collector.manage')}>
      <Table heads={[t('col.source'), t('col.on'), t('col.lastRun'), t('col.sent'), t('col.state'), '']}>
        {SOURCES.map((s) => {
          const st = h?.sources[s];
          const key = (s + '_enabled') as keyof CollectorConfig;
          const missing = s === 'ct' && h && !h.certstream;
          return (
            <tr key={s}>
              <td>{t('col.src.' + s)}<div className="dim">{t('col.about.' + s)}</div></td>
              <td><input type="checkbox" aria-label={t('col.src.' + s)} checked={!!c[key]} onChange={(e) => void save({ [key]: e.target.checked })} /></td>
              <td className="mono dim">{st?.last_run ?? '—'}</td>
              <td className="mono">{st ? st.sent : '—'}{st?.checked ? <div className="dim">{t('col.checked', { n: st.checked })}</div> : null}</td>
              <td className="wrap">{st?.running ? <span className="tag hit">{t('col.running')}</span>
                : missing ? <span className="dim">{t('col.needCertstream')}</span>
                : st?.error ? <span className="dim">{st.error}</span> : st?.last_ok ? <span className="tag up">{t('col.ok')}</span> : <span className="dim">—</span>}</td>
              <td className="num">{s !== 'ct' && <button className="ghost" disabled={!data.service_up || !c[key]} onClick={() => void run(s)}>{t('col.runNow')}</button>}</td>
            </tr>
          );
        })}
      </Table>
      <div className="grid g3" style={{ marginTop: 12 }}>
        <div><label htmlFor="cb">{t('col.brands')}</label>
          <textarea id="cb" rows={6} value={text.brands} onChange={(e) => setDraft({ ...text, brands: e.target.value })} /></div>
        <div><label htmlFor="ck">{t('col.keywords')}</label>
          <textarea id="ck" rows={6} value={text.keywords} onChange={(e) => setDraft({ ...text, keywords: e.target.value })} /></div>
        <div><label htmlFor="cc">{t('col.channels')}</label>
          <textarea id="cc" rows={6} placeholder="@channel_name" value={text.channels} onChange={(e) => setDraft({ ...text, channels: e.target.value })} /></div>
      </div>
      <div className="actions"><button disabled={!draft} onClick={() => void save({ brands: lines(text.brands), keywords: lines(text.keywords), channels: lines(text.channels) })}>{t('col.save')}</button></div>
      </fieldset>
      <p className="note">{t('col.hint')}</p>
      {h && (!h.urlhaus || !h.phishtank) && <p className="note">{t('col.keysHint')}</p>}
    </Panel>
  );
}

function OsintSettingsPanel() {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ['osint-settings'], queryFn: () => get<OsintSettings>('/settings/osint'), refetchInterval: 15_000 });
  const [diagnostics,setDiagnostics]=useState<{source:string;status:number|null;ok:boolean;error?:string}[]|null>(null);
  const [diagnosing,setDiagnosing]=useState(false);
  const diagnose=async()=>{setDiagnosing(true);try{const result=await post<{checks:{source:string;status:number|null;ok:boolean;error?:string}[]}>('/settings/osint/diagnostics',{});setDiagnostics(result.checks);}catch(e){toast.error(e);}finally{setDiagnosing(false);}};
  if (!data) return null;
  const save = async (change: Partial<Pick<OsintSettings, 'mentions_enabled' | 'daily_limit' | 'min_incidents'>>) => {
    try { await patch('/settings/osint', change); toast.show(t('osint.saved')); } catch (e) { toast.error(e); }
    await qc.invalidateQueries({ queryKey: ['osint-settings'] });
  };
  const num = (v: string, f: (n: number) => void) => { const n = parseInt(v, 10); if (Number.isFinite(n)) f(n); };
  return (
    <Panel title={t('osint.settings')} right={<ServiceTag status={data.service_up ? 'up' : 'down'} />} flush={false}>
      <dl className="facts">
        <dt>{t('osint.phones')}</dt><dd className="mono">{data.phones}</dd>
        <dt>{t('osint.analyzed')}</dt><dd className="mono">{data.offline_checked} / {data.phones}</dd>
        <dt>{t('osint.searchedCount')}</dt><dd className="mono">{data.mentions_checked} · {t('osint.today', { n: data.mentions_today, limit: data.daily_limit })}</dd>
        <dt>{t('osint.candidates')}</dt><dd className="mono">{data.candidates}</dd>
        <dt>{t('osint.provider')}</dt><dd>{data.mentions_available ? <span className="tag up">{t('osint.ready')}</span> : <span className="dim">{data.mentions_reason ?? t('osint.noService')}</span>}</dd>
      </dl>
      <div className="row" style={{ marginTop: 12 }}>
        <label className="check"><input type="checkbox" checked={data.mentions_enabled} onChange={(e) => void save({ mentions_enabled: e.target.checked })} /> {t('osint.auto')}</label>
        <div><label htmlFor="ol">{t('osint.limit')}</label><input id="ol" type="number" min={1} max={500} defaultValue={data.daily_limit} key={'l' + data.daily_limit} onBlur={(e) => num(e.target.value, (n) => n !== data.daily_limit && void save({ daily_limit: n }))} /></div>
        <div><label htmlFor="om">{t('osint.threshold')}</label><input id="om" type="number" min={1} max={50} defaultValue={data.min_incidents} key={'m' + data.min_incidents} onBlur={(e) => num(e.target.value, (n) => n !== data.min_incidents && void save({ min_incidents: n }))} /></div>
      </div>
      <p className="note">{t('osint.settingsHint')}</p><p className="note">{t('agentTools.osintNote')}</p><div className="actions"><button className="ghost" disabled={diagnosing} onClick={()=>void diagnose()}>{t('agentTools.diagnostics')}</button></div>{diagnostics&&<ul className="source-diagnostics">{diagnostics.map(d=><li key={d.source}><strong>{d.source}</strong><span className={'tag '+(d.ok?'up':'down')}>{d.status?'HTTP '+d.status:t('agentTools.connectionError')}</span></li>)}</ul>}
    </Panel>
  );
}

export function UsersPage() {
  const { t } = useTranslation();
  const { user: me } = useAuth();
  const [permissionsTarget,setPermissionsTarget] = useState<User | null>(null);
  const roles = useQuery({queryKey:['roles'],queryFn:()=>get<{roles:CustomRole[]}>('/roles'),enabled:can(me,'permissions.manage')});
  const toast = useToast();
  const qc = useQueryClient();
  const { data, error } = useQuery({ queryKey: ['users'], queryFn: () => get<{ users: User[] }>('/users') });
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;
  const change = async (u: User, choice: string) => {
    try {
      await patch('/users/' + u.id, { ...(choice.startsWith('custom:') ? {custom_role_id:Number(choice.slice(7))} : {role:choice}), expected_revision:u.permissions_revision });
      toast.show(t('customRoles.assigned'));
    } catch (e) { toast.error(e); }
    await Promise.all([qc.invalidateQueries({queryKey:['users']}),qc.invalidateQueries({queryKey:['roles']}),qc.invalidateQueries({queryKey:['user-permissions']})]);
  };
  const setPassword = async (u: User) => {
    const password = window.prompt(t('sec.newFor', { name: u.username }));
    if (!password) return;
    try {
      await post(`/users/${u.id}/password`, { password });
      toast.show(t('sec.passwordSet', { name: u.username }));
    } catch (e) { toast.error(e); }
  };
  return (
    <div>
      <PageHead title={t('users.title')} extra={<span className="dim mono">{data.users.length}</span>} />
      <Panel title={t('users.accounts')}>
        <Table heads={['#', t('auth.username'), t('auth.email'), t('users.roleCol'), t('recordAccess.departments'), t('common.created'), '']}>
          {data.users.map((u) => (
            <tr key={u.id}>
              <td className="mono dim">{u.id}</td>
              <td>{u.username}{u.id === me?.id && <span className="dim"> {t('users.you')}</span>}</td>
              <td className="mono wrap">{u.email ?? <Dash />}</td>
              <td style={{ minWidth: 170 }}>
                <select aria-label={t('users.roleFor', { name: u.username })} disabled={u.id === me?.id || !can(me, 'users.manage')} value={u.custom_role ? 'custom:'+u.custom_role.id : u.role}
                  onChange={(e) => void change(u, e.target.value)}>
                  {ROLES.map((r) => <option key={r} value={r}>{t('role.' + r)}</option>)}
                  {u.custom_role && !roles.data?.roles.some((r)=>r.id===u.custom_role!.id) && <option value={'custom:'+u.custom_role.id}>{u.custom_role.name}</option>}
                  {!!roles.data?.roles.length && <optgroup label={t('customRoles.title')}>{roles.data.roles.map((r)=><option key={r.id} value={'custom:'+r.id}>{r.name}</option>)}</optgroup>}
                </select>
              </td>
              <td><UserDepartment target={u}/></td>
              <td className="mono dim">{u.created_at}</td>
              <td className="num">{can(me, 'users.manage') && <button className="ghost" onClick={() => void setPassword(u)}>{t('sec.setPassword')}</button>} {can(me, 'permissions.manage') && <button className="ghost" disabled={u.role==='admin'} onClick={() => setPermissionsTarget(u)}>{t('access.edit')}</button>}</td>
            </tr>
          ))}
        </Table>
      </Panel>
      {roles.error && <p role="alert">{roles.error.message}</p>}
      {can(me,'departments.manage') && <Departments />}
      {can(me,'permissions.manage') && <RoleManager />}
      {permissionsTarget && <UserPermissions key={permissionsTarget.id} target={permissionsTarget} close={() => setPermissionsTarget(null)} />}
      <p className="note">{t('users.note')}</p>
    </div>
  );
}

export function AuditPage() {
  const { user } = useAuth();
  const { t } = useTranslation();
  const { data, error } = useQuery({ queryKey: ['audit'], queryFn: () => get<{ entries: AuditEntry[] }>('/audit') });
  const check = useQuery({ queryKey: ['audit-verify'], queryFn: () => get<AuditCheck>('/audit/verify'), enabled: can(user, 'audit.verify') });
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;
  return (
    <div>
      <PageHead title={t('audit.title')} extra={<>
        <span className="dim mono">{t('audit.last')}</span>
        {check.data && (check.data.intact
          ? <span className="tag up">{t('sec.auditOk', { n: check.data.records })}</span>
          : <span className="tag down">{t('sec.auditBroken', { n: check.data.first_broken })}</span>)}
      </>} />
      <p className="note" style={{ margin: '0 0 12px' }}>{t('sec.auditHint')}</p>
      <Panel title={t('audit.events')}>
        <Table heads={[t('audit.time'), t('audit.user'), t('audit.action'), t('audit.details')]}>
          {data.entries.map((e) => (
            <tr key={e.id}>
              <td className="mono dim">{e.created_at}</td><td>{e.user}</td>
              <td className="mono">{e.action}</td><td className="wrap">{e.details}</td>
            </tr>
          ))}
        </Table>
      </Panel>
    </div>
  );
}
