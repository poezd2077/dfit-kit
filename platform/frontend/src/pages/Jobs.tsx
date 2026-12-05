import Schedules from '../Schedules';
import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { get, post, put } from '../api';
import { useAuth } from '../auth';
import { can } from '../permissions';
import { Panel } from '../ui';
interface Job { id:number; schedule_id?:number|null; owner_id:number; kind:string; incident_id:number|null; state:string; model:string|null; action:string|null; created_at:string; finished_at:string|null; progress:{completed?:number;total?:number}; error:{message:string}|null; result:unknown }
type Limits={revision:number;max_running:number;max_per_user:number;max_queued:number;max_user_queued:number;daily_jobs:number;daily_tokens:number;daily_audio_seconds:number;daily_embedding_chars:number;daily_download_gib:number;timeout_seconds:number;history_days:number};
const ranges:Record<Exclude<keyof Limits,'revision'>,[number,number]>={max_running:[1,2],max_per_user:[1,2],max_queued:[1,2000],max_user_queued:[1,100],daily_jobs:[1,10000],daily_embedding_chars:[1000,100000000],daily_audio_seconds:[300,86400],daily_tokens:[512,10000000],daily_download_gib:[1,500],timeout_seconds:[30,7500],history_days:[1,365]};
function LimitEditor(){
 const {t}=useTranslation();const qc=useQueryClient();const [draft,setDraft]=useState<Limits|null>(null);const [error,setError]=useState('');const [sending,setSending]=useState(false);
 const q=useQuery({queryKey:['job-limits'],queryFn:()=>get<{limits:Limits}>('/settings/jobs')});const value=draft??q.data?.limits;
 return <Panel title={t('jobs.limits')} flush={false}>{q.error&&<p role="alert">{q.error.message}</p>}{value&&<form onSubmit={e=>{e.preventDefault();setSending(true);setError('');const {revision,...fields}=value;void put('/settings/jobs',{expected_revision:revision,...fields}).then(async()=>{setDraft(null);await qc.invalidateQueries({queryKey:['job-limits']});await qc.invalidateQueries({queryKey:['jobs']});}).catch(e=>setError(e.message)).finally(()=>setSending(false));}}>
 <div className="fields">{Object.entries(ranges).map(([key,[min,max]])=><label key={key}>{t('jobs.settings.'+key)}<input type="number" required min={min} max={max} step={1} value={value[key as keyof Limits]} disabled={sending} onChange={e=>setDraft({...value,[key]:Number(e.target.value)})}/></label>)}</div><button disabled={sending}>{t('jobs.save')}</button>{error&&<p role="alert">{error}</p>}</form>}</Panel>;
}
export default function JobsPage(){
 const [params]=useSearchParams();const requested=params.get('job');const {t}=useTranslation();const {user}=useAuth();const [before,setBefore]=useState<number|null>(null);const [mine,setMine]=useState(false);const [selected,setSelected]=useState<number|null>(null);const [error,setError]=useState('');const [cancelling,setCancelling]=useState<number|null>(null);const qc=useQueryClient();
 useEffect(()=>{const id=Number(requested);if(Number.isSafeInteger(id)&&id>0)setSelected(id);},[requested]);
 const q=useQuery({queryKey:['jobs',before,mine],queryFn:()=>get<{jobs:Job[];next_before:number|null;usage:{jobs:number;tokens:number;audio_seconds:number;embedding_chars:number;download_bytes:number};limits:Limits}>(`/jobs?mine=${mine}${before?'&before='+before:''}`),refetchInterval:2000});
 const detail=useQuery({queryKey:['job-detail',selected],queryFn:()=>get<{job:Job}>(`/jobs/${selected}`),enabled:selected!==null,refetchInterval:2000});
 return <><h1>{t('jobs.title')}</h1><p>{t('jobs.note')}</p><p className="note">{t('jobs.budgetNote')}</p>
 {q.data&&<p role="status">{t('jobs.usage',{jobs:q.data.usage.jobs+'/'+q.data.limits.daily_jobs,audio:(q.data.usage.audio_seconds??0)+'/'+q.data.limits.daily_audio_seconds,chars:(q.data.usage.embedding_chars??0)+'/'+q.data.limits.daily_embedding_chars,tokens:q.data.usage.tokens+'/'+q.data.limits.daily_tokens,download:(q.data.usage.download_bytes/1024**3).toFixed(2)+'/'+q.data.limits.daily_download_gib})}</p>}
 <div className="actions">{user?.role==='admin'&&<label><input type="checkbox" checked={mine} onChange={e=>{setMine(e.target.checked);setBefore(null);setSelected(null);}}/>{t('jobs.mine')}</label>}<button className="ghost" onClick={()=>{setBefore(null);void q.refetch();}}>{t('jobs.refresh')}</button></div>
 {(q.error||error)&&<p role="alert">{q.error?.message??error}</p>}
 {selected!==null&&!q.data?.jobs.some(j=>j.id===selected)&&<Panel title={t('jobs.result')+' #'+selected} flush={false}>{detail.error&&<p role="alert">{detail.error.message}</p>}{detail.data&&<pre className="wrap">{JSON.stringify(detail.data.job.result??{state:detail.data.job.state,error:detail.data.job.error},null,2)}</pre>}</Panel>}
 {q.data&&!q.data.jobs.length&&<p>{t('jobs.empty')}</p>}
 {q.data?.jobs.map(j=><article key={j.id} style={{borderBottom:'1px solid var(--line2)',padding:'12px 0'}}>
 {j.schedule_id&&<p className="note">{t('schedules.from',{id:j.schedule_id})}</p>}<strong>#{j.id} · {(j.kind==='assistant_chat'?t('assistant.title'):t('jobs.kinds.'+j.kind))}</strong>{j.model&&<span className="mono"> · {j.action} {j.model}</span>}
 <p role="status">{t('jobs.states.'+j.state)} · {j.created_at} UTC{j.finished_at&&' → '+j.finished_at+' UTC'}</p>
 {!!j.progress.total&&<progress max={j.progress.total} value={j.progress.completed??0} aria-label={t('modelManager.progress')}/>}
 {j.error&&<p role="alert">{j.error.message}</p>}
 <div className="actions">{j.incident_id&&<Link to={'/incidents/'+j.incident_id}>{t('jobs.open')} #{j.incident_id}</Link>}
 <button className="ghost" onClick={()=>setSelected(selected===j.id?null:j.id)}>{t('jobs.result')}</button>
 {can(user,'jobs.cancel')&&['queued','running','cancel_requested'].includes(j.state)&&<button className="ghost" disabled={j.state==='cancel_requested'||cancelling===j.id} onClick={()=>{setCancelling(j.id);setError('');void post(`/jobs/${j.id}/cancel`,{}).then(()=>qc.invalidateQueries({queryKey:['jobs']})).catch(e=>setError(e.message)).finally(()=>setCancelling(null));}}>{t('jobs.cancel')}</button>}</div>
 {selected===j.id&&detail.error&&<p role="alert">{detail.error.message}</p>}
 {selected===j.id&&detail.data&&<pre className="wrap">{JSON.stringify(detail.data.job.result??{state:detail.data.job.state,error:detail.data.job.error},null,2)}</pre>}
 </article>)}
 {q.data?.next_before&&<button className="ghost" onClick={()=>{setBefore(q.data!.next_before);setSelected(null);}}>{t('jobs.more')}</button>}
 {can(user,'schedules.manage')&&<Schedules/>}
 {user?.role==='admin'&&<LimitEditor/>}</>;
}
