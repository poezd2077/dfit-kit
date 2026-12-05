import { useState, type FormEvent } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { api, get, post, put } from './api';
import { permissionCatalog, toggleRolePermission } from './permissions';
import type { CustomRole } from './types';
import { Panel } from './ui';

export default function RoleManager() {
  const { t, i18n } = useTranslation();
  const qc=useQueryClient();
  const query=useQuery({queryKey:['roles'],queryFn:()=>get<{roles:CustomRole[]}>('/roles')});
  const [open,setOpen]=useState(false);
  const [editing,setEditing]=useState<CustomRole | null>(null);
  const [name,setName]=useState('');
  const [base,setBase]=useState<'user' | 'investigator'>('investigator');
  const [permissions,setPermissions]=useState<string[]>([]);
  const [removing,setRemoving]=useState<CustomRole | null>(null);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [saved,setSaved]=useState(false);
  const start=(role:CustomRole | null)=>{
    setEditing(role);setName(role?.name ?? '');setBase(role?.base_role ?? 'investigator');
    setPermissions(role?.permissions ?? []);setOpen(true);setError('');setSaved(false);setRemoving(null);
  };
  const refresh=async()=>{
    await Promise.all([qc.invalidateQueries({queryKey:['roles']}),qc.invalidateQueries({queryKey:['users']}),qc.invalidateQueries({queryKey:['user-permissions']})]);
  };
  const save=async(e:FormEvent)=>{
    e.preventDefault();if(busy)return;
    setBusy(true);setError('');setSaved(false);
    try {
      const body={name:name.trim(),base_role:base,permissions,...(editing?{expected_revision:editing.revision}:{})};
      if(editing) await put('/roles/'+editing.id,body);else await post('/roles',body);
      setOpen(false);setEditing(null);setSaved(true);await refresh();
    }catch(e){setError(e instanceof Error?e.message:t('common.error'));}finally{setBusy(false);}
  };
  const remove=async()=>{
    if(!removing || busy)return;
    setBusy(true);setError('');setSaved(false);
    try {
      await api('DELETE','/roles/'+removing.id,{expected_revision:removing.revision});
      setRemoving(null);await refresh();
    }catch(e){setError(e instanceof Error?e.message:t('common.error'));}finally{setBusy(false);}
  };
  return <Panel title={t('customRoles.title')} flush={false}>
    <p className="note">{t('customRoles.note')}</p>
    {query.error && <p role="alert">{query.error.message}</p>}
    {error && <p role="alert">{error}</p>}
    {saved && <p role="status">{t('customRoles.saved')}</p>}
    <div className="actions">
      <button type="button" disabled={busy} onClick={()=>start(null)}>{t('customRoles.new')}</button>
      <button type="button" className="ghost" disabled={busy || query.isFetching} onClick={()=>{setOpen(false);setRemoving(null);setError('');void query.refetch();}}>{t('access.refresh')}</button>
    </div>
    {query.data?.roles.map((role)=><article key={role.id} style={{borderBottom:'1px solid var(--line2)',padding:'12px 0'}}>
      <strong className="wrap">{role.name}</strong>
      <p className="note">{t('customRoles.summary',{base:t('role.'+role.base_role),permissions:role.permissions.length,members:role.members})}</p>
      <div className="actions">
        <button type="button" className="ghost" disabled={busy} onClick={()=>start(role)}>{t('common.edit')}</button>
        <button type="button" className="ghost danger" disabled={busy || role.members>0} onClick={()=>{setRemoving(role);setError('');setOpen(false);}}>{t('common.delete')}</button>
      </div>
      {role.members>0 && <p className="note">{t('customRoles.inUse')}</p>}
    </article>)}
    {query.data && !query.data.roles.length && <p className="dim">{t('customRoles.empty')}</p>}
    {removing && <div role="group" aria-label={t('customRoles.confirmDelete')}>
      <p>{t('customRoles.deleteName',{name:removing.name})}</p>
      <div className="actions"><button type="button" className="danger" disabled={busy} onClick={()=>void remove()}>{t('common.delete')}</button>
        <button type="button" className="ghost" disabled={busy} onClick={()=>setRemoving(null)}>{t('common.cancel')}</button></div>
    </div>}
    {open && <form onSubmit={(e)=>void save(e)}>
      <h3>{editing?t('customRoles.editing',{name:editing.name}):t('customRoles.new')}</h3>
      <label htmlFor="custom-role-name">{t('customRoles.name')}</label>
      <input id="custom-role-name" required maxLength={80} value={name} disabled={busy} onChange={(e)=>setName(e.target.value)} />
      <label htmlFor="custom-role-base">{t('customRoles.base')}</label>
      <select id="custom-role-base" value={base} disabled={busy || !!editing} onChange={(e)=>{setBase(e.target.value as 'user' | 'investigator');setPermissions([]);}}>
        <option value="user">{t('customRoles.publicBase')}</option><option value="investigator">{t('customRoles.staffBase')}</option>
      </select>
      <p className="note">{t('customRoles.baseNote')}</p>
      <p>{t('customRoles.selected',{n:permissions.length})}</p>
      <p className="note">{t('customRoles.dependencies')}</p>
      <div style={{maxHeight:450,overflowY:'auto'}}>{permissionCatalog.filter((p)=>!p.admin_only && (!p.staff_only || base==='investigator')).map((p)=><label key={p.id} className="check" style={{display:'flex',padding:'8px 0'}}>
        <input type="checkbox" id={'role-permission-'+p.id} disabled={busy} checked={permissions.includes(p.id)} onChange={(e)=>setPermissions(toggleRolePermission(permissions,p.id,e.target.checked))}/>
        {p.labels[i18n.language as 'ru' | 'kk' | 'en'] ?? p.id}
      </label>)}</div>
      <div className="actions"><button disabled={busy || !name.trim()}>{t('common.save')}</button>
        <button type="button" className="ghost" disabled={busy} onClick={()=>setOpen(false)}>{t('common.cancel')}</button></div>
    </form>}
  </Panel>;
}
