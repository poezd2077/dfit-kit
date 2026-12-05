import {useState} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {useTranslation} from 'react-i18next';
import {get,patch} from './api';
import {useAuth} from './auth';
import {can} from './permissions';
import {useDepartments} from './Departments';
import type {StaffUser} from './types';
export default function RecordAssignment({id,kind,assignee,department}:{id:number;kind:'incidents'|'requests';assignee:number|null;department:number|null}){
 const {user}=useAuth();const {t}=useTranslation();const qc=useQueryClient();
 const allowed=can(user,kind+'.assign');const staff=useQuery({queryKey:['staff'],queryFn:()=>get<{staff:StaffUser[]}>('/staff'),enabled:allowed});const deps=useDepartments(can(user,'departments.view'));
 const [who,setWho]=useState<string|null>(null),[dept,setDept]=useState<string|null>(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 if(!allowed)return null;
 const save=async()=>{setBusy(true);setError('');try{await patch(`/${kind}/${id}/assignment`,{...(who!==null?{assignee_id:who?Number(who):null}:{}),...(dept!==null?{department_id:dept?Number(dept):null}:{})});setWho(null);setDept(null);await Promise.all([qc.invalidateQueries({queryKey:['incident',String(id)]}),qc.invalidateQueries({queryKey:['requests']})]);}catch(e){setError(e instanceof Error?e.message:t('common.error'));}finally{setBusy(false);}};
 return <div style={{padding:12,border:'1px solid var(--line2)'}}><h3>{t('recordAccess.assignment')}</h3><label htmlFor={`assign-${kind}-${id}`}>{t('cases.assignee')}</label><select id={`assign-${kind}-${id}`} value={who??String(assignee??'')} disabled={busy} onChange={(e)=>setWho(e.target.value)}><option value="">{t('cases.nobody')}</option>{staff.data?.staff?.map((s)=><option key={s.id} value={s.id}>{s.username}</option>)}</select>
  <p className="note">{t('recordAccess.departments')}: {deps.data?.departments?.find((d)=>d.id===department)?.name??t('recordAccess.noDepartment')}</p>
  {can(user,'departments.manage')&&<><label htmlFor={`record-dept-${kind}-${id}`}>{t('recordAccess.moveDepartment')}</label><select id={`record-dept-${kind}-${id}`} value={dept??String(department??'')} disabled={busy} onChange={(e)=>setDept(e.target.value)}><option value="">{t('recordAccess.noDepartment')}</option>{deps.data?.departments?.map((d)=><option key={d.id} value={d.id}>{d.name}</option>)}</select></>}
  {error&&<p role="alert">{error}</p>}<div className="actions"><button type="button" disabled={busy||(who===null&&dept===null)} onClick={()=>void save()}>{t('recordAccess.saveAssignment')}</button></div>
 </div>;
}
