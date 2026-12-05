import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, put } from './api';
import { effectivePermissions, permissionCatalog } from './permissions';
import type { User } from './types';
import { Panel } from './ui';
interface Snapshot { incident_scope?:string;request_scope?:string;scope_overrides?:{incidents:string|null;requests:string|null}; custom_role?:{id:number;name:string;revision:number}|null; role_defaults?:string[]; role: string; revision: number; overrides: Record<string, boolean>; permissions: string[] }
export default function UserPermissions({ target, close }: { target: User; close: () => void }) {
  const { t, i18n } = useTranslation();
  const qc = useQueryClient();
  const query = useQuery({ queryKey: ['user-permissions',target.id], queryFn: () => get<Snapshot>(`/users/${target.id}/permissions`) });
  const [draft,setDraft] = useState<Record<string,boolean> | null>(null);
  const [baseRevision,setBaseRevision] = useState<number | null>(null);
  const [scopeDraft,setScopeDraft]=useState<{incidents:string|null;requests:string|null}|null>(null);
  const [busy,setBusy] = useState(false);
  const [error,setError] = useState('');
  const [saved,setSaved] = useState(false);
  const current = draft ?? query.data?.overrides ?? {};
  const scopes=scopeDraft??query.data?.scope_overrides??{incidents:null,requests:null};
  const limited=(scopes.incidents??'all')!=='all'||(scopes.requests??(query.data?.role==='user'?'own':'all'))!=='all';
  const effective = effectivePermissions(query.data?.role ?? target.role,current,query.data?.role_defaults).filter((id)=>!limited||!['audit.view','audit.verify','osint.configure','services.manage'].includes(id));
  const label = (id: string) => { const p=permissionCatalog.find((p) => p.id===id);return p?.labels[i18n.language as 'ru' | 'kk' | 'en'] ?? id; };
  const save = async () => {
    if (!query.data || (!draft&&!scopeDraft) || busy) return;
    setBusy(true);setError('');setSaved(false);
    try {
      const result = await put<Snapshot>(`/users/${target.id}/permissions`, { expected_revision: baseRevision ?? query.data.revision, overrides: current, ...(scopeDraft?{incident_scope:scopes.incidents,request_scope:scopes.requests}:{}) });
      qc.setQueryData(['user-permissions',target.id],result); setDraft(null);setScopeDraft(null); setBaseRevision(null); setSaved(true);
    } catch(e) {setError(e instanceof Error ? e.message : t('common.error'));}
    finally {setBusy(false);}
  };
  return <Panel title={t('access.forUser',{name:target.username})} flush={false}>
    <p className="note">{t('access.note')}</p>
    {query.error && <p role="alert">{query.error.message}</p>}
    {error && <p role="alert">{error}</p>}
    {saved && <p role="status">{t('access.saved')}</p>}
    {query.data && <>
      <p>{t('access.revision',{n:query.data.revision})} · {query.data.custom_role?.name ?? t('role.'+query.data.role)}</p>
      <p className="note">{t('recordAccess.scopeNote')}</p><p className="note">{t('recordAccess.personalNote')}</p>
      {(['incidents','requests'] as const).map((kind)=><div key={kind}><label htmlFor={'scope-'+kind}>{t('recordAccess.'+kind)}</label><select id={'scope-'+kind} value={scopes[kind]??''} disabled={busy||(kind==='requests'&&query.data.role==='user')} onChange={(e)=>{if(draft===null&&scopeDraft===null)setBaseRevision(query.data!.revision);setScopeDraft({...scopes,[kind]:e.target.value||null});setSaved(false);}}><option value="">{t('recordAccess.inherit')}</option>{['own','assigned','department','all'].map((value)=><option key={value} value={value}>{t('recordAccess.'+value)}</option>)}</select></div>)}
      <div style={{maxHeight:550,overflowY:'auto'}}>{permissionCatalog.map((p) => {
        const restricted = p.admin_only || p.staff_only && query.data.role==='user';
        return <div key={p.id} style={{borderBottom:'1px solid var(--line2)',padding:'8px 0'}}>
          <label htmlFor={'permission-'+p.id}>{label(p.id)}</label>
          <select id={'permission-'+p.id} disabled={busy || restricted} value={current[p.id]===undefined?'default':current[p.id]?'allow':'deny'} onChange={(e) => {
            if (draft===null&&scopeDraft===null) setBaseRevision(query.data!.revision); const next={...current}; if (e.target.value==='default') delete next[p.id];else next[p.id]=e.target.value==='allow';setDraft(next);setSaved(false);
          }}><option value="default">{t('access.default')}</option><option value="allow">{t('access.allow')}</option><option value="deny">{t('access.deny')}</option></select>
          <p className="note">{t(effective.includes(p.id)?'access.enabled':'access.disabled')}{restricted && ' · '+t('access.roleLimit')}
            {!!p.requires.length && ' · '+t('access.requires',{items:p.requires.map(label).join(', ')})}</p>
        </div>;
      })}</div>
      <div className="actions">
        <button disabled={(!draft&&!scopeDraft) || busy} onClick={() => void save()}>{t('common.save')}</button>
        <button className="ghost" disabled={busy} onClick={() => {setBaseRevision(query.data!.revision);setDraft({});setScopeDraft({incidents:null,requests:null});setSaved(false);}}>{t('access.reset')}</button>
        <button className="ghost" disabled={busy} onClick={() => {setDraft(null);setScopeDraft(null);setBaseRevision(null);setError('');setSaved(false);void query.refetch();}}>{t('access.refresh')}</button>
        <button className="ghost" disabled={busy} onClick={close}>{t('common.cancel')}</button>
      </div>
    </>}
  </Panel>;
}
