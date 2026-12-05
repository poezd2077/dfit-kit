import {ScheduleCreator} from './Schedules';
import {useState,useEffect} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {useTranslation} from 'react-i18next';
import {Link} from 'react-router-dom';
import {useAuth} from './auth';
import {can} from './permissions';
import {get,post} from './api';
import {LANGUAGES} from './i18n';
import {Panel,TypeTag} from './ui';
import type {IndicatorType} from './types';
type Source={id:string;tool:string;text:string};
type Statement={text:string;source:string;quote:string};
type Proposal={type:IndicatorType;value:string;source:string;quote:string};
type Plan={id:number;tools:string[];language:string;model:string;source_hash:string;expires_at:string;expired:boolean};
type PlanView={plan:Plan;stale:boolean;sources:Source[]|null;journal:{action:string;job_id:number|null;created_at:string}[];decisions:{job_id:number;index:number;decision:string}[]};
type Result={stale?:boolean;sources:Source[];result:{facts:Statement[];hypotheses:Statement[];next_steps:Statement[];indicators:Proposal[];limitations:string[]}};
type Job={id:number;plan_id:number;state:string;result:Result|null;error:{message:string}|null};
export default function IncidentAgent({id}:{id:number}){
 const {t,i18n}=useTranslation();const {user}=useAuth();const qc=useQueryClient();const [selected,setSelected]=useState<number|null>(null);const [tools,setTools]=useState<string[]>([]);const [language,setLanguage]=useState(i18n.language);const [sending,setSending]=useState(false);const [error,setError]=useState('');const [jobId,setJobId]=useState<number|null>(null);const [confirmed,setConfirmed]=useState(false);
 const base=`/incidents/${id}/agent`;
 const list=useQuery({queryKey:['agent-plans',id],queryFn:()=>get<{plans:{id:number;created_at:string}[];tools:string[]}>(base)});
 const pid=selected??list.data?.plans[0]?.id;
 const plan=useQuery({queryKey:['agent-plan',id,pid],queryFn:()=>get<PlanView>(`${base}/${pid}`),enabled:!!pid});
 const history=useQuery({queryKey:['agent-jobs',id],queryFn:()=>get<{jobs:Job[]}>(`/jobs?mine=true&kind=incident_agent&incident_id=${id}`),refetchInterval:3000});
 const jid=jobId??history.data?.jobs.find(j=>j.plan_id===pid)?.id;
 const job=useQuery({queryKey:['agent-job',jid],queryFn:()=>get<{job:Job}>(`/jobs/${jid}`),enabled:!!jid,refetchInterval:q=>['queued','running','cancel_requested'].includes(q.state.data?.job.state??'queued')?1500:false});
 const detail=job.data?.job;const result=detail?.result;const p=plan.data?.plan;
 // Историю другого плана показываем только после явного выбора соответствующего плана.
 useEffect(()=>{if(detail&&['succeeded','failed','cancelled','interrupted'].includes(detail.state))void qc.invalidateQueries({queryKey:['agent-plan',id]});},[detail?.state,id,qc]);
 const belongs=!!detail&&!!p&&detail.plan_id===p.id;
 const busy=sending||['queued','running','cancel_requested'].includes(detail?.state??'');
 const stale=plan.data?.stale||(belongs&&result?.stale);
 const refresh=async()=>{await qc.invalidateQueries({queryKey:['agent-plan',id]});await qc.invalidateQueries({queryKey:['agent-jobs',id]});await qc.invalidateQueries({queryKey:['incident',String(id)]});};
 const create=async()=>{setSending(true);setError('');try{const v=await post<{plan_id:number}>(base,{language,tools});setSelected(v.plan_id);setConfirmed(false);setJobId(null);await qc.invalidateQueries({queryKey:['agent-plans',id]});}catch(e){setError((e as Error).message);}finally{setSending(false);}};
 const run=async()=>{if(!p||!confirmed)return;setSending(true);setError('');try{const v=await post<{job_id:number}>(`${base}/${p.id}/run`,{source_hash:p.source_hash});setJobId(v.job_id);setConfirmed(false);await refresh();}catch(e){setError((e as Error).message);}finally{setSending(false);}};
 const decide=async(index:number,decision:string)=>{if(!p||!detail)return;setSending(true);setError('');try{await post(`${base}/${p.id}/decisions`,{job_id:detail.id,proposal_index:index,decision});await refresh();}catch(e){setError((e as Error).message);}finally{setSending(false);}};
 const statements=(items:Statement[])=>items.length?<ul>{items.map((s,i)=><li key={i}>{s.text}<p className="note pre wrap">[{s.source}] «{s.quote}»</p></li>)}</ul>:<p>—</p>;
 return <Panel title={t('agent.title')} flush={false}><p className="note">{t('agent.note')}</p><details><summary>{t('agent.open')}</summary>
 {(list.error||plan.error||history.error||job.error||error)&&<p role="alert">{list.error?.message??plan.error?.message??history.error?.message??job.error?.message??error}</p>}
 <form onSubmit={e=>{e.preventDefault();void create();}}><label htmlFor={'agent-language-'+id}>{t('agent.language')}</label><select id={'agent-language-'+id} value={language} disabled={busy} onChange={e=>setLanguage(e.target.value)}>{LANGUAGES.map(l=><option value={l.code} key={l.code}>{l.label}</option>)}</select>
 <p>{t('agent.readComplaint')}</p>{list.data?.tools.map(tool=><label key={tool} className="agent-check"><input type="checkbox" disabled={busy} checked={tools.includes(tool)} onChange={e=>setTools(e.target.checked?[...tools,tool]:tools.filter(s=>s!==tool))}/>{t('agent.tools.'+tool)}</label>)}
 <button disabled={busy}>{t('agent.plan')}</button></form>
 {list.data&&<><label htmlFor={'agent-history-'+id}>{t('agent.plans')}</label><select id={'agent-history-'+id} value={pid??''} onChange={e=>{setSelected(Number(e.target.value));setConfirmed(false);setJobId(null);}}><option value="">—</option>{list.data.plans.map(p=><option value={p.id} key={p.id}>#{p.id} · {p.created_at} UTC</option>)}</select></>}
 {p&&<article><h4>{t('agent.planTitle',{id:p.id})}</h4><p>{t('agent.model')}: <span className="mono">{p.model}</span> · {p.language}</p><ol><li>{t('agent.readComplaint')}</li>{p.tools.map(tool=><li key={tool}>{t('agent.tools.'+tool)}</li>)}<li>{t('agent.synthesize')}</li><li>{t('agent.review')}</li></ol><p className="note">{t('agent.cost')} · {t('agent.expires',{at:p.expires_at})}</p>
 {(stale||p.expired)&&<p role="alert">{t('agent.stale')}</p>}
 <label className="agent-check"><input type="checkbox" checked={confirmed} disabled={busy||!!stale||p.expired} onChange={e=>setConfirmed(e.target.checked)}/>{t('agent.confirm')}</label><div className="actions"><button disabled={busy||!confirmed||!!stale||p.expired} onClick={()=>void run()}>{t('agent.run')}</button><button className="ghost" disabled={sending} onClick={()=>{void plan.refetch();void job.refetch();}}>{t('jobs.refresh')}</button></div>
 <details><summary>{t('agent.sources')}</summary>{plan.data?.sources?.map(s=><div key={s.id}><strong>{s.id} · {t('agent.tools.'+s.tool)}</strong><pre className="wrap">{s.text}</pre></div>)}</details>
 <ScheduleCreator kind="incident_agent" sourcePlanId={p.id}/><details><summary>{t('agent.journal')}</summary>{plan.data?.journal.map((e,i)=><p key={i}>{e.created_at} UTC · {t('agent.events.'+e.action)}{e.job_id&&` · #${e.job_id}`}</p>)}</details></article>}
 {detail&&<p role="status">#{detail.id} · {t('jobs.states.'+detail.state)} · <Link to="/jobs">{t('jobs.title')}</Link></p>}{detail?.error&&<p role="alert">{detail.error.message}</p>}
 {belongs&&result&&!stale&&<article><h4>{t('agent.facts')}</h4>{statements(result.result.facts)}<h4>{t('agent.hypotheses')}</h4>{statements(result.result.hypotheses)}<h4>{t('agent.next')}</h4>{statements(result.result.next_steps)}<h4>{t('agent.proposals')}</h4>{result.result.indicators.map((item,index)=>{
 const decision=plan.data?.decisions.find(d=>d.job_id===detail!.id&&d.index===index);
 return <div key={index}><TypeTag type={item.type}/> <span className="mono wrap">{item.value}</span><p className="note wrap">[{item.source}] «{item.quote}»</p>{decision?<p>{t('agent.decisions.'+decision.decision)}</p>:can(user,'agent.apply')&&<div className="actions"><button disabled={sending} onClick={()=>void decide(index,'accept')}>{t('agent.accept')}</button><button className="ghost" disabled={sending} onClick={()=>void decide(index,'reject')}>{t('agent.reject')}</button></div>}</div>;
 })}{!result.result.indicators.length&&<p>—</p>}<h4>{t('agent.limitations')}</h4><ul>{result.result.limitations.map((s,i)=><li key={i}>{s}</li>)}</ul></article>}
 <label htmlFor={'agent-job-history-'+id}>{t('agent.runs')}</label><select id={'agent-job-history-'+id} value={jid??''} onChange={e=>setJobId(e.target.value?Number(e.target.value):null)}><option value="">—</option>{history.data?.jobs.filter(j=>j.plan_id===pid).map(j=><option key={j.id} value={j.id}>#{j.id} · {t('jobs.states.'+j.state)}</option>)}</select>
 </details></Panel>;
}
