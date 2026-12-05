import {useEffect,useState} from 'react';
import {Link} from 'react-router-dom';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {useTranslation} from 'react-i18next';
import {download,get,post} from './api';
import {can} from './permissions';
import {useAuth} from './auth';
type Result={matches:{evidence_id:number;incident_id:number;filename:string;title:string;kind:string;phash_distance:number|null;dhash_distance:number|null}[];more:boolean;coverage:{prepared:number;invalid:number;total:number}};
const active=(state?:string)=>['queued','running','cancel_requested'].includes(state??'');
export function ImagePreparation({id}:{id:number}){
 const {t}=useTranslation();const [jobId,setJob]=useState<number|null>(null);const [error,setError]=useState('');const [sending,setSending]=useState(false);const qc=useQueryClient();const {user}=useAuth();
 const q=useQuery({queryKey:['image-coverage',id],queryFn:()=>get<{coverage:Result['coverage']}>(`/incidents/${id}/images`)});
 const job=useQuery({queryKey:['image-index',jobId],queryFn:()=>get<{job:{state:string;progress:{completed?:number;total?:number};error:{message:string}|null}}>(`/jobs/${jobId}`),enabled:!!jobId,refetchInterval:q=>active(q.state.data?.job.state)||!q.state.data?1200:false});
 const busy=sending||active(job.data?.job.state);
 useEffect(()=>{if(job.data&&!active(job.data.job.state)){void qc.invalidateQueries({queryKey:['image-coverage',id]});}},[job.data?.job.state,id,qc]);
 return <div><h3>{t('imageMatch.title')}</h3><p className="note">{t('imageMatch.note')}</p><p>{t('imageMatch.prepareNote')}</p>{q.data&&<p role="status">{t('imageMatch.coverage',{...q.data.coverage})}</p>}
 <div className="actions"><button type="button" className="ghost" disabled={busy||!q.data||q.data.coverage.prepared+q.data.coverage.invalid>=q.data.coverage.total} onClick={()=>{setSending(true);setError('');void post<{job_id?:number}>(`/incidents/${id}/images`,{}).then(v=>{if(v.job_id)setJob(v.job_id);void q.refetch();}).catch(e=>setError(e.message)).finally(()=>setSending(false));}}>{t('imageMatch.prepare')}</button><button type="button" className="ghost" onClick={()=>void q.refetch()}>{t('jobs.refresh')}</button><Link to="/jobs">{t('jobs.title')}</Link></div>
 {job.data&&<p role="status">#{jobId} · {t('jobs.states.'+job.data.job.state)} {job.data.job.progress.completed??0}/{job.data.job.progress.total??0}</p>}
 {active(job.data?.job.state)&&can(user,'jobs.cancel')&&<button type="button" className="ghost" disabled={sending||job.data?.job.state==='cancel_requested'} onClick={()=>{setSending(true);void post(`/jobs/${jobId}/cancel`,{}).then(()=>qc.invalidateQueries({queryKey:['image-index',jobId]})).catch(e=>setError(e.message)).finally(()=>setSending(false));}}>{t('jobs.cancel')}</button>}
 {(error||q.error||job.error||job.data?.job.error)&&<p role="alert">{error||q.error?.message||job.error?.message||job.data?.job.error?.message}</p>}
 </div>;
}
export default function ImageMatches({id,eid}:{id:number;eid:number}){
 const {t}=useTranslation();const {user}=useAuth();const qc=useQueryClient();const [jobId,setJob]=useState<number|null>(null);const [sending,setSending]=useState(false);const [error,setError]=useState('');const [exact,setExact]=useState<Result|null>(null);
 const latest=useQuery({queryKey:['image-latest',id],queryFn:()=>get<{jobs:{id:number;evidence_id:number}[]}>(`/jobs?mine=true&kind=image_search&incident_id=${id}`)});const chosen=jobId??latest.data?.jobs.find(j=>j.evidence_id===eid)?.id;
 const job=useQuery({queryKey:['image-job',chosen],queryFn:()=>get<{job:{state:string;result:Result|null;error:{message:string}|null}}>(`/jobs/${chosen}`),enabled:!!chosen,refetchInterval:q=>active(q.state.data?.job.state)||!q.state.data?1200:false});
 const busy=sending||active(job.data?.job.state);const result=exact??job.data?.job.result;
 const path=`/incidents/${id}/evidence/${eid}/image-matches`;
 return <div style={{borderTop:'1px solid var(--line2)',marginTop:12,paddingTop:12}}><div className="actions">
 <button type="button" className="ghost" disabled={busy} onClick={()=>{setSending(true);setError('');void get<Result>(path).then(setExact).catch(e=>setError(e.message)).finally(()=>setSending(false));}}>{t('imageMatch.exact')}</button>
 <button type="button" className="ghost" disabled={busy} onClick={()=>{setSending(true);setError('');setExact(null);void post<{job_id:number}>(path,{}).then(v=>setJob(v.job_id)).catch(e=>setError(e.message)).finally(()=>setSending(false));}}>{t('imageMatch.similar')}</button></div>
 {job.data&&<p role="status">#{chosen} · {t('jobs.states.'+job.data.job.state)}</p>}{active(job.data?.job.state)&&can(user,'jobs.cancel')&&<button type="button" className="ghost" disabled={sending||job.data?.job.state==='cancel_requested'} onClick={()=>{setSending(true);void post(`/jobs/${chosen}/cancel`,{}).then(()=>qc.invalidateQueries({queryKey:['image-job',chosen]})).catch(e=>setError(e.message)).finally(()=>setSending(false));}}>{t('jobs.cancel')}</button>}
 {(error||job.error||job.data?.job.error)&&<p role="alert">{error||job.error?.message||job.data?.job.error?.message}</p>}
 {result&&<><p className="note">{t('imageMatch.resultNote')}</p>{!result.matches.length&&<p>{t('imageMatch.empty')}</p>}{result.matches.map(m=><article key={m.evidence_id} style={{padding:'10px 0'}}><Link to={'/incidents/'+m.incident_id}>#{m.incident_id} · {m.title}</Link><p className="wrap">#{m.evidence_id} · {m.filename}</p><p>{t('imageMatch.kinds.'+m.kind)}{m.kind==='similar'&&' · '+t('imageMatch.distance',{p:m.phash_distance,d:m.dhash_distance})}</p><button type="button" className="ghost" onClick={()=>void download(`/incidents/${m.incident_id}/evidence/${m.evidence_id}/download`,m.filename).catch(e=>setError(e.message))}>{t('evidence.download')}</button></article>)}{result.more&&<p>{t('imageMatch.more')}</p>}</>}
 </div>;
}
