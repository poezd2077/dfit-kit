import {useState} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {useTranslation} from 'react-i18next';
import {get,patch,post,put} from './api';
import {can} from './permissions';
import {useAuth} from './auth';
import {Panel} from './ui';
import type {User} from './types';
export interface Department {id:number;name:string;revision:number}
export function useDepartments(enabled=true){return useQuery({queryKey:['departments'],queryFn:()=>get<{departments:Department[]}>('/departments'),enabled});}
export default function Departments(){
 const {t}=useTranslation();const query=useDepartments();const qc=useQueryClient();
 const [name,setName]=useState(''),[editing,setEditing]=useState<Department|null>(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 const save=async()=>{setBusy(true);setError('');try{if(editing)await put('/departments/'+editing.id,{name,expected_revision:editing.revision});else await post('/departments',{name});setEditing(null);setName('');await Promise.all([qc.invalidateQueries({queryKey:['departments']}),qc.invalidateQueries({queryKey:['users']})]);}catch(e){setError(e instanceof Error?e.message:t('common.error'));}finally{setBusy(false);}};
 return <Panel title={t('recordAccess.departments')} flush={false}>
  <p className="note">{t('recordAccess.departmentNote')}</p>{query.error&&<p role="alert">{query.error.message}</p>}{error&&<p role="alert">{error}</p>}
  {query.data?.departments?.map((d)=><div className="actions" key={d.id}><span>{d.name}</span><button className="ghost" disabled={busy} onClick={()=>{setEditing(d);setName(d.name);setError('');}}>{t('common.edit')}</button></div>)}
  <form onSubmit={(e)=>{e.preventDefault();void save();}}><label htmlFor="department-name">{t('recordAccess.departmentName')}</label><input id="department-name" required maxLength={80} value={name} disabled={busy} onChange={(e)=>setName(e.target.value)}/><div className="actions"><button disabled={busy||!name.trim()}>{editing?t('common.save'):t('common.create')}</button>{editing&&<button type="button" className="ghost" disabled={busy} onClick={()=>{setEditing(null);setName('');}}>{t('common.cancel')}</button>}</div></form>
 </Panel>;
}
export function UserDepartment({target}:{target:User}){
 const {user}=useAuth();const {t}=useTranslation();const qc=useQueryClient();const q=useDepartments(can(user,'departments.view'));
 const [busy,setBusy]=useState(false),[error,setError]=useState('');
 const update=async(value:string)=>{setBusy(true);setError('');try{await patch(`/users/${target.id}/department`,{department_id:value?Number(value):null,expected_revision:target.permissions_revision});await Promise.all([qc.invalidateQueries({queryKey:['users']}),qc.invalidateQueries({queryKey:['user-permissions']})]);}catch(e){setError(e instanceof Error?e.message:t('common.error'));}finally{setBusy(false);}};
 return <><select aria-label={t('recordAccess.departmentFor',{name:target.username})} value={target.department_id??''} disabled={busy||!can(user,'departments.manage')} onChange={(e)=>void update(e.target.value)}><option value="">{t('recordAccess.noDepartment')}</option>{q.data?.departments?.map((d)=><option key={d.id} value={d.id}>{d.name}</option>)}</select>{error&&<p role="alert">{error}</p>}</>;
}
