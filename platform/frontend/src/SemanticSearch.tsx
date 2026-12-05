import {useEffect,useState} from 'react';
import {Link} from 'react-router-dom';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {useTranslation} from 'react-i18next';
import {get,post} from './api';
import {useAuth} from './auth';
import {can} from './permissions';
import {Panel} from './ui';
interface Match {id:number;title:string;excerpt:string;score:number}
interface Result {matches?:Match[];prepared?:number;stale?:boolean;approximate?:boolean}
interface Job {id:number;state:string;result:Result|null;progress:{completed?:number;total?:number};error:{message:string}|null}
const active=(state?:string)=>['queued','running','cancel_requested'].includes(state??'');
function useSemanticJob(id:number,kind:string,chosen:number|null){
 const latest=useQuery({queryKey:['semantic-latest',id,kind],queryFn:()=>get<{jobs:{id:number}[]}>(`/jobs?mine=true&incident_id=${id}&kind=${kind}`)});
 const jobId=chosen??latest.data?.jobs[0]?.id;
 return useQuery({queryKey:['semantic-job',jobId],queryFn:()=>get<{job:Job}>(`/jobs/${jobId}`),enabled:!!jobId,refetchInterval:q=>active(q.state.data?.job.state)||!q.state.data?1200:false});
}
export default function SemanticSearch({id}:{id:number}){
 const {t}=useTranslation();const {user}=useAuth();const qc=useQueryClient();const [searchId,setSearch]=useState<number|null>(null);const [indexId,setIndex]=useState<number|null>(null);const [score,setScore]=useState('0.65');const [sending,setSending]=useState(false);const [error,setError]=useState('');
 const status=useQuery({queryKey:['semantic-status',id],queryFn:()=>get<{configured:boolean;eligible:boolean;model:string;coverage:{total:number;prepared:number}}>(`/incidents/${id}/similar`)});
 const search=useSemanticJob(id,'semantic_search',searchId);const index=useSemanticJob(id,'semantic_index',indexId);
 const searchJob=search.data?.job,indexJob=index.data?.job;const busy=sending||active(searchJob?.state)||active(indexJob?.state);
 useEffect(()=>{if(indexJob&&!active(indexJob.state)){void qc.invalidateQueries({queryKey:['semantic-status',id]});}},[indexJob?.state,id,qc]);
 useEffect(()=>{if(searchJob&&!active(searchJob.state)){void qc.invalidateQueries({queryKey:['semantic-status',id]});}},[searchJob?.state,id,qc]);
 const run=async(indexing:boolean)=>{
  setSending(true);setError('');try{const reply=await post<{job_id?:number}>(`/incidents/${id}/similar${indexing?'/index':''}`,indexing?{}:{min_score:Number(score)});if(reply.job_id){if(indexing)setIndex(reply.job_id);else setSearch(reply.job_id);}await status.refetch();}catch(e){setError(e instanceof Error?e.message:t('common.error'));}finally{setSending(false);}
 };
 const progress=(job:Job|undefined)=>job&&<div><p role="status">#{job.id} · {t('jobs.states.'+job.state)}</p>{job.progress.total!=null&&<><progress max={job.progress.total} value={job.progress.completed??0} aria-label={t('semantic.progress')}/><span> {job.progress.completed??0}/{job.progress.total}</span></>}{job.error&&<p role="alert">{job.error.message}</p>}{job.result?.prepared!=null&&<p>{t('semantic.preparedBatch',{n:job.result.prepared})}</p>}{job.result?.stale&&<p role="alert">{t('semantic.stale')}</p>}{active(job.state)&&can(user,'jobs.cancel')&&<button className="ghost" type="button" disabled={sending||job.state==='cancel_requested'} onClick={()=>{setSending(true);void post(`/jobs/${job.id}/cancel`,{}).then(()=>qc.invalidateQueries({queryKey:['semantic-job',job.id]})).catch(e=>setError(e.message)).finally(()=>setSending(false));}}>{t('jobs.cancel')}</button>}</div>;
 const ready=!!status.data?.configured&&!!status.data.eligible;
 return <Panel title={t('semantic.title')} flush={false}><p className="note">{t('semantic.note')}</p>
 {status.error&&<p role="alert">{status.error.message}</p>}{status.data&&<><p role="status">{t('semantic.coverage',{n:status.data.coverage.prepared,total:status.data.coverage.total})}</p>{!status.data.configured&&<p>{t('semantic.notConfigured')}</p>}{!status.data.eligible&&<p>{t('semantic.ineligible')}</p>}</>}
 <p className="note">{t('semantic.prepareNote')}</p><label htmlFor={'semantic-score-'+id}>{t('semantic.threshold')}</label><input id={'semantic-score-'+id} type="number" min={0} max={1} step={.05} value={score} disabled={busy} onChange={e=>setScore(e.target.value)}/>
 <div className="actions"><button type="button" disabled={busy||!ready||!score.trim()||!Number.isFinite(Number(score))||Number(score)<0||Number(score)>1} onClick={()=>void run(false)}>{t('semantic.search')}</button><button type="button" className="ghost" disabled={busy||!ready||status.data!.coverage.prepared>=status.data!.coverage.total} onClick={()=>void run(true)}>{t('semantic.prepare')}</button><Link to="/jobs">{t('jobs.title')}</Link></div>
 {(error||search.error||index.error)&&<p role="alert">{error||search.error?.message||index.error?.message}</p>}
 {progress(indexJob)}{progress(searchJob)}
 {searchJob?.result&&!searchJob.result.stale&&<><p className="note">{t(searchJob.result.approximate?'semantic.approximate':'semantic.exact')}</p>{!searchJob.result.matches?.length&&<p>{t('semantic.empty')}</p>}{searchJob.result.matches?.map(m=><article key={m.id} style={{borderTop:'1px solid var(--line2)',padding:'12px 0'}}><Link to={'/incidents/'+m.id}>#{m.id} · {m.title}</Link><p>{t('semantic.score',{n:m.score.toFixed(3)})}</p><p className="pre wrap">{m.excerpt}</p></article>)}</>}
 </Panel>;
}
