import {useState} from 'react';
import {useQuery} from '@tanstack/react-query';
import {useTranslation} from 'react-i18next';
import {Link} from 'react-router-dom';
import {get,post} from './api';
import {Panel} from './ui';
import {speechScore} from './evaluation';
type Case={id:string;language:string;title:string;description:string;anchors:string[];expected_indicators:{type:string;value:string}[]};
type Suite={version:string;cases:Case[];documents:{id:string;text:string}[];queries:{id:string;text:string}[];speech_references:{id:string;language:string;text:string}[]};
type Report={task:string;model:string;model_digest:string;suite_version:string;by_language:Record<string,Record<string,number|null>>;cases:{id:string;language:string;answer?:unknown;ranking?:unknown;contract_valid?:boolean}[]};
type Job={id:number;model:string;task:string;state:string;created_at:string;progress:{completed?:number;total?:number};error:{message:string}|null;result:{report?:Report}|null};
function save(value:unknown,name:string){const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:'application/json'}));const link=document.createElement('a');link.href=url;link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
function SpeechComparison({suite}:{suite:Suite}){
 const {t}=useTranslation();const [id,setId]=useState(suite.speech_references[0].id);const [text,setText]=useState('');const [score,setScore]=useState<ReturnType<typeof speechScore>|null>(null);
 const reference=suite.speech_references.find(r=>r.id===id)!;
 return <details><summary>{t('evaluation.speech')}</summary><p className="note">{t('evaluation.speechNote')}</p><label>{t('evaluation.reference')}<select aria-label={t('evaluation.reference')} value={id} onChange={e=>{setId(e.target.value);setText('');setScore(null);}}>{suite.speech_references.map(r=><option key={r.id}>{r.id}</option>)}</select></label><p>{reference.text}</p>
 <label>{t('evaluation.transcript')}<textarea maxLength={2000} value={text} onChange={e=>{setText(e.target.value);setScore(null);}}/></label><button type="button" onClick={()=>setScore(speechScore(reference.text,text))}>{t('evaluation.compare')}</button>
 {score&&<div role="status"><p>WER: {(score.wer*100).toFixed(1)}% · CER: {(score.cer*100).toFixed(1)}%</p><button className="ghost" onClick={()=>save({schema:'tip-speech-comparison-v1',source:'manual_text_comparison',model_verified:false,suite_version:suite.version,case_id:id,normalization:'NFKC; lowercase; punctuation-as-space; collapse whitespace; CER without spaces',...score},`speech-${id}.json`)}>{t('evaluation.download')}</button></div>}</details>;
}
export default function ModelEvaluation(){
 const {t}=useTranslation();const [model,setModel]=useState('');const [task,setTask]=useState('complaints');const [selected,setSelected]=useState<number|null>(null);const [sending,setSending]=useState(false);const [error,setError]=useState('');
 const suite=useQuery({queryKey:['model-evaluation-suite'],queryFn:()=>get<{suite:Suite;local_runtime:boolean}>('/settings/ai/evaluation')});
 const models=useQuery({queryKey:['ai-settings'],queryFn:()=>get<{models:{name:string}[]}>('/settings/ai')});
 const history=useQuery({queryKey:['model-evaluation-history'],queryFn:()=>get<{jobs:Job[]}>('/jobs?kind=model_evaluate'),refetchInterval:3000});
 const detail=useQuery({queryKey:['model-evaluation-job',selected],queryFn:()=>get<{job:Job}>(`/jobs/${selected}`),enabled:selected!==null,refetchInterval:query=>query.state.data&&['succeeded','failed','cancelled','interrupted'].includes(query.state.data.job.state)?false:1500});
 const job=detail.data?.job,report=job?.result?.report;
 return <Panel title={t('evaluation.title')} flush={false}><p>{t('evaluation.note')}</p><p className="note">{t('evaluation.review')}</p>
 {(suite.error||models.error||history.error||detail.error||error)&&<p role="alert">{suite.error?.message??models.error?.message??history.error?.message??detail.error?.message??error}</p>}
 {suite.data&&<><p className="mono">{suite.data.suite.version}</p>{!suite.data.local_runtime&&<p role="status">{t('evaluation.localOnly')}</p>}
 <form onSubmit={e=>{e.preventDefault();setSending(true);setError('');void post<{job_id:number}>('/settings/ai/evaluation',{model,task}).then(v=>{setSelected(v.job_id);void history.refetch();}).catch(e=>setError(e.message)).finally(()=>setSending(false));}}>
 <label>{t('evaluation.model')}<select aria-label={t('evaluation.model')} required value={model} onChange={e=>setModel(e.target.value)}><option value="">{t('aiModels.none')}</option>{models.data?.models.map(m=><option key={m.name}>{m.name}</option>)}</select></label>
 <label>{t('evaluation.task')}<select aria-label={t('evaluation.task')} value={task} onChange={e=>setTask(e.target.value)}><option value="complaints">{t('evaluation.complaints')}</option><option value="retrieval">{t('evaluation.retrieval')}</option></select></label>
 <p className="note">{task==='complaints'?t('evaluation.costGeneration',{n:suite.data.suite.cases.length,tokens:suite.data.suite.cases.length*900}):t('evaluation.costRetrieval',{n:suite.data.suite.documents.length+suite.data.suite.queries.length,chars:[...suite.data.suite.documents,...suite.data.suite.queries].reduce((n,r)=>n+Array.from(r.text).length,0)})}</p>
 <button disabled={sending||!model||!suite.data.local_runtime}>{t('evaluation.start')}</button><button type="button" className="ghost" onClick={()=>{void suite.refetch();void models.refetch();void history.refetch();}}>{t('jobs.refresh')}</button></form>
 <details><summary>{t('evaluation.dataset')}</summary>{suite.data.suite.cases.map(c=><article key={c.id}><h4>{c.id} · {c.title}</h4><p>{c.description}</p><p>{t('evaluation.anchors')}: {c.anchors.join(' · ')}</p><p>{t('evaluation.expected')}: {c.expected_indicators.map(i=>i.value).join(', ')||'—'}</p></article>)}</details>
 <SpeechComparison suite={suite.data.suite}/></>}
 <label>{t('evaluation.history')}<select aria-label={t('evaluation.history')} value={selected??''} onChange={e=>setSelected(e.target.value?Number(e.target.value):null)}><option value="">—</option>{history.data?.jobs.map(j=><option key={j.id} value={j.id}>#{j.id} · {j.model} · {t('evaluation.'+j.task)} · {t('jobs.states.'+j.state)} · {j.created_at} UTC</option>)}</select></label>
 {job&&<><p role="status">#{job.id} · {t('jobs.states.'+job.state)}</p>{!!job.progress.total&&<progress max={job.progress.total} value={job.progress.completed??0}/>}<Link to="/jobs">{t('jobs.title')}</Link>{job.error&&<p role="alert">{job.error.message}</p>}</>}
 {report&&<div><p className="mono wrap">{report.model} · {report.model_digest}</p><button className="ghost" onClick={()=>save(report,`evaluation-${job!.id}.json`)}>{t('evaluation.download')}</button><div className="table-scroll"><table><thead><tr><th>{t('evaluation.metric')}</th><th>Русский</th><th>Қазақша</th></tr></thead><tbody>{Object.keys(report.by_language.ru).map(key=><tr key={key}><th scope="row">{t('evaluation.metrics.'+key)}</th>{['ru','kk'].map(lang=><td key={lang}>{report.by_language[lang][key]===null?'—':Number.isInteger(report.by_language[lang][key])?report.by_language[lang][key]:report.by_language[lang][key]?.toFixed(3)}</td>)}</tr>)}</tbody></table></div><p className="note">{t('evaluation.metricNote')}</p>
 {report.cases.map(c=><details key={c.id}><summary>{c.id}{c.contract_valid!==undefined&&' · '+t(c.contract_valid?'evaluation.valid':'evaluation.invalid')}</summary><p>{suite.data?.suite.cases.find(s=>s.id===c.id)?.description??suite.data?.suite.queries.find(s=>s.id===c.id)?.text}</p><pre className="wrap">{JSON.stringify(c,null,2)}</pre></details>)}</div>}</Panel>;
}
