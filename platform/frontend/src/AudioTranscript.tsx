import {useEffect,useRef,useState} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {useTranslation} from 'react-i18next';
import {get,getAudioFile,post,put} from './api';
import {useAuth} from './auth';
import {can} from './permissions';
import {LANGUAGES} from './i18n';
interface Transcript {id:number;language:string;revision:number;duration:number;raw_text:string;reviewed_text:string|null;segments:{start:number;end:number;text:string}[];applied_at:string|null;model_digest:string}
const active=(state?:string)=>['queued','running','cancel_requested'].includes(state??'');
const clock=(n:number)=>`${Math.floor(n/60).toString().padStart(2,'0')}:${Math.floor(n%60).toString().padStart(2,'0')}`;
export default function AudioTranscript({id,eid,mime,description}:{id:number;eid:number;mime:string;description?:string}){
 const {t,i18n}=useTranslation();const {user}=useAuth();const qc=useQueryClient();const [language,setLanguage]=useState(i18n.language);const [jobId,setJob]=useState<number|null>(null);const [draft,setDraft]=useState<string|null>(null);const [busy,setBusy]=useState(false);const [error,setError]=useState('');const [media,setMedia]=useState('');const audio=useRef<HTMLAudioElement>(null);
 const path=`/incidents/${id}/evidence/${eid}/audio`;
 const caps=useQuery({queryKey:['audio-capabilities'],queryFn:()=>get<{available:boolean}>('/audio/capabilities')});
 const saved=useQuery({queryKey:['audio-transcripts',eid],queryFn:()=>get<{transcripts:Transcript[]}>(path)});
 const latest=useQuery({queryKey:['audio-latest',id],queryFn:()=>get<{jobs:{id:number;evidence_id:number}[]}>(`/jobs?mine=true&kind=audio_transcribe&incident_id=${id}`)});const chosen=jobId??latest.data?.jobs.find(j=>j.evidence_id===eid)?.id;
 const job=useQuery({queryKey:['audio-job',chosen],queryFn:()=>get<{job:{state:string;result:{transcript:Transcript}|null;error:{message:string}|null}}>(`/jobs/${chosen}`),enabled:!!chosen,refetchInterval:q=>active(q.state.data?.job.state)||!q.state.data?1500:false});
 useEffect(()=>{if(job.data&&!active(job.data.job.state)){void qc.invalidateQueries({queryKey:['audio-transcripts',eid]});}},[job.data?.job.state,eid,qc]);
 useEffect(()=>()=>{if(media)URL.revokeObjectURL(media);},[media]);
 const transcript=saved.data?.transcripts[0]??job.data?.job.result?.transcript;
 const version=transcript?.revision;
 useEffect(()=>{setDraft(null);},[transcript?.id,version]);
 const working=busy||active(job.data?.job.state);
 const run=async()=>{setBusy(true);setError('');try{const v=await post<{job_id:number}>(path,{language});setJob(v.job_id);}catch(e){setError(e instanceof Error?e.message:t('common.error'));}finally{setBusy(false);}};
 const review=async()=>{if(!transcript)return;setBusy(true);setError('');try{await put(`${path}/${transcript.id}`,{expected_revision:transcript.revision,text:draft??transcript.reviewed_text??transcript.raw_text});await saved.refetch();}catch(e){setError(e instanceof Error?e.message:t('common.error'));}finally{setBusy(false);}};
 const apply=async()=>{if(!transcript||description===undefined)return;setBusy(true);setError('');try{await post(`${path}/${transcript.id}/apply`,{expected_revision:transcript.revision,expected_description:description});await saved.refetch();await qc.invalidateQueries({queryKey:['incident',String(id)]});}catch(e){setError(e instanceof Error?e.message:t('common.error'));}finally{setBusy(false);}};
 return <div style={{borderTop:'1px solid var(--line2)',paddingTop:12,marginTop:12}}><h4>{t('audio.title')}</h4><p className="note">{t('audio.note')}</p><p className="note">{t('audio.limits')}</p>
 <button type="button" className="ghost" disabled={busy} onClick={()=>{setBusy(true);setError('');void getAudioFile(`/incidents/${id}/evidence/${eid}/download`).then(blob=>setMedia(URL.createObjectURL(new Blob([blob],{type:mime})))).catch(e=>setError(e.message)).finally(()=>setBusy(false));}}>{t('audio.listen')}</button>{media&&<audio ref={audio} controls preload="metadata" src={media} style={{width:'100%',marginTop:8}}/>}
 {caps.data&&!caps.data.available&&<p role="status">{t('audio.notConfigured')}</p>}
 <label htmlFor={'audio-language-'+eid}>{t('audio.language')}</label><select id={'audio-language-'+eid} value={language} disabled={working} onChange={e=>setLanguage(e.target.value)}>{LANGUAGES.map(l=><option key={l.code} value={l.code}>{l.label}</option>)}</select><div className="actions"><button type="button" disabled={working||!caps.data?.available} onClick={()=>void run()}>{t('audio.run')}</button>{active(job.data?.job.state)&&can(user,'jobs.cancel')&&<button type="button" className="ghost" disabled={busy||job.data?.job.state==='cancel_requested'} onClick={()=>{setBusy(true);void post(`/jobs/${chosen}/cancel`,{}).then(()=>qc.invalidateQueries({queryKey:['audio-job',chosen]})).catch(e=>setError(e.message)).finally(()=>setBusy(false));}}>{t('jobs.cancel')}</button>}</div>
 {job.data&&<p role="status">#{chosen} · {t('jobs.states.'+job.data.job.state)}</p>}{(error||caps.error||saved.error||job.error||job.data?.job.error)&&<p role="alert">{error||caps.error?.message||saved.error?.message||job.error?.message||job.data?.job.error?.message}</p>}
 {transcript&&<><p>{t('audio.source',{id:transcript.id,language:transcript.language,duration:clock(transcript.duration)})}</p><p className="note">{t('audio.warning')}</p>
 <details><summary>{t('audio.timestamps')}</summary>{transcript.segments.map((s,n)=><p key={n} className="wrap"><button type="button" className="ghost mono" disabled={!media} onClick={()=>{if(audio.current)audio.current.currentTime=s.start;}}>{clock(s.start)}–{clock(s.end)}</button> {s.text}</p>)}</details>
 {!transcript.raw_text.trim()&&<p>{t('audio.noSpeech')}</p>}
 <label htmlFor={'audio-review-'+eid}>{t('audio.review')}</label><textarea id={'audio-review-'+eid} rows={7} maxLength={50000} value={draft??transcript.reviewed_text??transcript.raw_text} disabled={working||!!transcript.applied_at} onChange={e=>setDraft(e.target.value)}/><div className="actions"><button type="button" disabled={working||!!transcript.applied_at||!(draft??transcript.reviewed_text??transcript.raw_text).trim()} onClick={()=>void review()}>{t('audio.saveReview')}</button>
 {can(user,'audio.apply')&&<button type="button" disabled={working||!!transcript.applied_at||!transcript.reviewed_text||draft!==null||description===undefined} onClick={()=>void apply()}>{t('audio.apply')}</button>}</div>
 {transcript.applied_at&&<><p role="status">{t('audio.applied')}</p>{can(user,'ai.use')&&description!==undefined&&<button type="button" className="ghost" onClick={()=>{const node=document.getElementById('ai-analysis-'+id);if(node){const details=node.querySelector('details');if(details)details.open=true;node.scrollIntoView({behavior:'smooth',block:'start'});}}}>{t('audio.analyze')}</button>}</>}
 {description===undefined&&<p className="note">{t('audio.originalIncident')}</p>}
 </>}
 </div>;
}
