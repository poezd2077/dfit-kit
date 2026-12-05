import {useState,type FormEvent} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {useTranslation} from 'react-i18next';
import {api,get,post,put} from '../api';
import {useAuth} from '../auth';
import {can} from '../permissions';
import {useToast} from '../toast';
import {Empty,ErrorPanel,Loading,PageHead,Panel,ServiceTag,Table} from '../ui';
interface Service {id:number;name:string;url:string;api_version:string;enabled:boolean;revision:number;status:'up'|'down'|'unknown'}
export default function ServiceManagement(){
 const {t}=useTranslation(),{user}=useAuth(),toast=useToast(),qc=useQueryClient();
 const query=useQuery({queryKey:['services'],queryFn:()=>get<{services:Service[]}>('/services'),refetchInterval:10000});
 const [edit,setEdit]=useState<Service|null>(null),[name,setName]=useState(''),[url,setUrl]=useState(''),[version,setVersion]=useState('v1'),[busy,setBusy]=useState(false),[logs,setLogs]=useState<Service|null>(null),[deleting,setDeleting]=useState<Service|null>(null);
 const logQuery=useQuery({queryKey:['service-logs',logs?.id],queryFn:()=>get<{entries:{id:number;event:string;status:number|null;duration_ms:number|null;created_at:string}[]}>(`/services/${logs!.id}/logs`),enabled:!!logs&&can(user,'services.logs'),refetchInterval:logs?5000:false});
 const refresh=()=>qc.invalidateQueries({queryKey:['services']});
 const run=async(action:()=>Promise<unknown>)=>{if(busy)return;setBusy(true);try{await action();await refresh();}catch(e){toast.error(e);}finally{setBusy(false);}};
 const save=(e:FormEvent)=>{e.preventDefault();void run(async()=>{if(edit)await put(`/services/${edit.id}`,{url,api_version:version,enabled:edit.enabled,expected_revision:edit.revision});else await post('/services',{name,url,api_version:version});setEdit(null);setName('');setUrl('');setVersion('v1');});};
 if(query.error)return <ErrorPanel error={query.error}/>;if(!query.data)return <Loading/>;
 return <div><PageHead title={t('svcs.title')}/><p className="page-intro">{t('serviceAdmin.note')}</p><div className="grid">
 <Panel title={t('svcs.list')} right={<button className="ghost" onClick={()=>void refresh()}>{t('aiModels.refresh')}</button>}>
 {query.data.services.length?<Table heads={[t('svcs.service'),t('svcs.address'),t('common.state'),t('serviceAdmin.integration'),t('serviceAdmin.actions')]}>{query.data.services.map(s=><tr key={s.id}>
 <td><strong>{s.name}</strong><div className="mono dim">{s.api_version}</div></td><td className="mono wrap">{s.url}</td><td><ServiceTag status={s.status}/></td><td><span className={'tag '+(s.enabled?'up':'')}>{t(s.enabled?'serviceAdmin.enabled':'serviceAdmin.disabled')}</span></td>
 <td><div className="service-actions">{can(user,'services.logs')&&<button className="ghost" onClick={()=>setLogs(s)}>{t('serviceAdmin.logs')}</button>}{can(user,'services.manage')&&<><button className="ghost" disabled={busy} onClick={()=>{setEdit(s);setName(s.name);setUrl(s.url);setVersion(s.api_version);}}>{t('serviceAdmin.edit')}</button><button className="ghost" disabled={busy} onClick={()=>void run(()=>put(`/services/${s.id}`,{url:s.url,api_version:s.api_version,enabled:!s.enabled,expected_revision:s.revision}))}>{t(s.enabled?'serviceAdmin.disable':'serviceAdmin.enable')}</button><button className="ghost danger" disabled={busy} onClick={()=>setDeleting(s)}>{t('serviceAdmin.delete')}</button></>}</div></td></tr>)}</Table>:<Empty>{t('svcs.empty')}</Empty>}
 </Panel>
 {deleting&&<Panel title={t('serviceAdmin.delete')} flush={false}><p>{t('serviceAdmin.confirmDelete',{name:deleting.name})}</p><div className="actions"><button className="danger" disabled={busy} onClick={()=>void run(async()=>{await api('DELETE',`/services/${deleting.id}`,{expected_revision:deleting.revision});if(edit?.id===deleting.id)setEdit(null);setDeleting(null);})}>{t('serviceAdmin.delete')}</button><button className="ghost" onClick={()=>setDeleting(null)}>{t('common.cancel')}</button></div></Panel>}
 {logs&&<Panel title={t('serviceAdmin.logs')+' · '+logs.name} right={<button className="ghost" onClick={()=>setLogs(null)}>{t('common.cancel')}</button>} flush={false}><p className="note">{t('serviceAdmin.logNote')}</p>{logQuery.error&&<ErrorPanel error={logQuery.error}/>}<div className="service-log" role="log" aria-label={t('serviceAdmin.logs')}>{logQuery.data?.entries.map(e=><div key={e.id}><time>{e.created_at} UTC</time><strong>{e.event}</strong><span>{e.status??'—'}</span><span>{e.duration_ms==null?'':e.duration_ms+' ms'}</span></div>)}{logQuery.data?.entries.length===0&&<Empty>{t('serviceAdmin.emptyLogs')}</Empty>}</div></Panel>}
 {can(user,'services.manage')&&<Panel title={edit?t('serviceAdmin.edit'):t('svcs.manual')} flush={false}><form onSubmit={save}><div className="fields"><div><label htmlFor="service-name">{t('svcs.name')}</label><input id="service-name" required maxLength={64} value={name} disabled={!!edit||busy} onChange={e=>setName(e.target.value)} pattern="[A-Za-z0-9._-]+"/></div><div><label htmlFor="service-url">{t('svcs.address')}</label><input id="service-url" type="url" required value={url} disabled={busy} onChange={e=>setUrl(e.target.value)} placeholder="http://127.0.0.1:8107"/></div><div><label htmlFor="service-api">{t('serviceAdmin.api')}</label><input id="service-api" required value={version} maxLength={16} disabled={busy} onChange={e=>setVersion(e.target.value)}/></div></div><div className="actions"><button disabled={busy}>{t(edit?'common.save':'common.add')}</button>{edit&&<button type="button" className="ghost" onClick={()=>{setEdit(null);setName('');setUrl('');setVersion('v1');}}>{t('common.cancel')}</button>}</div></form></Panel>}
 </div></div>;
}
