import { useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, patch, post, put } from '../api';
import { useAuth } from '../auth';
import { useToast } from '../toast';
import type { AuditCheck, AuditEntry, CollectorConfig, CollectorSettings, OsintSettings, Role, Service, User } from '../types';
import { Dash, Empty, ErrorPanel, Loading, PageHead, Panel, ServiceTag, Table } from '../ui';

const ROLES: Role[] = ['admin', 'investigator', 'user'];

export function ServicesPage() {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const { data, error } = useQuery({ queryKey: ['services'], queryFn: () => get<{ services: Service[] }>('/services'), refetchInterval: 10_000 });
  const version = useQuery({ queryKey: ['version'], queryFn: () => get<{ version: string }>('/version') });
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;
  const add = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await post('/services', { name, url });
      setName(''); setUrl('');
      await qc.invalidateQueries();
    } catch (err) { toast.error(err); }
  };
  return (
    <div>
      <PageHead title={t('svcs.title')} extra={version.data && <span className="dim mono">{t('svcs.version', { v: version.data.version })}</span>} />
      <div className="grid">
        <Panel title={t('svcs.list')}>
          {data.services.length ? (
            <Table heads={[t('svcs.service'), t('svcs.address'), 'API', t('common.state'), t('svcs.registered')]}>
              {data.services.map((s) => (
                <tr key={s.id}>
                  <td><span className={'dot ' + s.status} />{s.name}</td>
                  <td className="mono">{s.url}</td>
                  <td className="mono dim">{s.api_version}</td>
                  <td><ServiceTag status={s.status} /></td>
                  <td className="mono dim">{s.registered_at}</td>
                </tr>
              ))}
            </Table>
          ) : <Empty>{t('svcs.empty')}</Empty>}
        </Panel>
        <p className="note">{t('svcs.note')}</p>
        <TelegramSettingsPanel />
        <OsintSettingsPanel />
        <CollectorPanel />
        <Panel title={t('svcs.manual')} flush={false}>
          <form onSubmit={add}>
            <div className="row">
              <div><label htmlFor="sn">{t('svcs.name')}</label><input id="sn" placeholder="graph-service" required value={name} onChange={(e) => setName(e.target.value)} /></div>
              <div><label htmlFor="su">{t('svcs.address')}</label><input id="su" placeholder="http://127.0.0.1:8103" required value={url} onChange={(e) => setUrl(e.target.value)} /></div>
              <button className="fit">{t('common.add')}</button>
            </div>
          </form>
        </Panel>
      </div>
    </div>
  );
}

const SOURCES = ['feeds', 'ct', 'dnstwist', 'telegram'] as const;
const lines = (v: string) => v.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);

function CollectorPanel() {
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
      <p className="note">{t('osint.settingsHint')}</p>
    </Panel>
  );
}

export function UsersPage() {
  const { t } = useTranslation();
  const { user: me } = useAuth();
  const toast = useToast();
  const qc = useQueryClient();
  const { data, error } = useQuery({ queryKey: ['users'], queryFn: () => get<{ users: User[] }>('/users') });
  if (error) return <ErrorPanel error={error} />;
  if (!data) return <Loading />;
  const change = async (u: User, role: Role) => {
    try {
      await patch('/users/' + u.id, { role });
      toast.show(`${u.username}: ${t('role.' + role)}`);
    } catch (e) { toast.error(e); }
    await qc.invalidateQueries({ queryKey: ['users'] });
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
        <Table heads={['#', t('auth.username'), t('auth.email'), t('users.roleCol'), t('common.created'), '']}>
          {data.users.map((u) => (
            <tr key={u.id}>
              <td className="mono dim">{u.id}</td>
              <td>{u.username}{u.id === me?.id && <span className="dim"> {t('users.you')}</span>}</td>
              <td className="mono wrap">{u.email ?? <Dash />}</td>
              <td style={{ minWidth: 170 }}>
                <select aria-label={t('users.roleFor', { name: u.username })} disabled={u.id === me?.id} value={u.role}
                  onChange={(e) => void change(u, e.target.value as Role)}>
                  {ROLES.map((r) => <option key={r} value={r}>{t('role.' + r)}</option>)}
                </select>
              </td>
              <td className="mono dim">{u.created_at}</td>
              <td className="num"><button className="ghost" onClick={() => void setPassword(u)}>{t('sec.setPassword')}</button></td>
            </tr>
          ))}
        </Table>
      </Panel>
      <p className="note">{t('users.note')}</p>
    </div>
  );
}

export function AuditPage() {
  const { t } = useTranslation();
  const { data, error } = useQuery({ queryKey: ['audit'], queryFn: () => get<{ entries: AuditEntry[] }>('/audit') });
  const check = useQuery({ queryKey: ['audit-verify'], queryFn: () => get<AuditCheck>('/audit/verify') });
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

function TelegramSettingsPanel() {
  const { t } = useTranslation();
  const toast = useToast();
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ['telegram-settings'], queryFn: () => get<{ configured: boolean; enabled: boolean }>('/settings/telegram') });
  const save = async (enabled: boolean) => {
    try { await patch('/settings/telegram', { enabled }); await qc.invalidateQueries({ queryKey: ['telegram-settings'] }); } catch (e) { toast.error(e); }
  };
  return <Panel title={t('tg.title')} flush={false}>
    <p>{t(data?.configured ? 'tg.ready' : 'tg.configure')}</p>
    <label className="check"><input type="checkbox" disabled={!data?.configured} checked={data?.enabled ?? false} onChange={(e) => void save(e.target.checked)} /> {t('tg.enabled')}</label>
  </Panel>;
}
