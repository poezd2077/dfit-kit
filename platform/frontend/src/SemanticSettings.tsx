import {useState} from 'react';
import {useQuery,useQueryClient} from '@tanstack/react-query';
import {useTranslation} from 'react-i18next';
import {get,put} from './api';
import {Panel} from './ui';
export default function SemanticSettings(){
 const {t}=useTranslation();const qc=useQueryClient();const [draft,setDraft]=useState<string|null>(null);const [sending,setSending]=useState(false);const [error,setError]=useState('');
 const q=useQuery({queryKey:['semantic-settings'],queryFn:()=>get<{settings:{model:string;digest:string;revision:number};models:{name:string}[];runtime_up:boolean}>('/settings/semantic')});
 const value=draft??q.data?.settings.model??'';const listed=q.data?.models.some(m=>m.name===value);
 return <Panel title={t('semantic.settings')} flush={false}><p className="note">{t('semantic.settingsNote')}</p>
 {q.error&&<p role="alert">{q.error.message}</p>}{q.data&&<form onSubmit={e=>{e.preventDefault();setSending(true);setError('');void put('/settings/semantic',{expected_revision:q.data.settings.revision,model:value}).then(async()=>{setDraft(null);await qc.invalidateQueries({queryKey:['semantic-settings']});await qc.invalidateQueries({queryKey:['ai-settings']});await qc.invalidateQueries({queryKey:['semantic-status']});}).catch(e=>setError(e.message)).finally(()=>setSending(false));}}>
 <label htmlFor="embedding-model">{t('semantic.select')}</label><select id="embedding-model" value={value} disabled={sending} onChange={e=>setDraft(e.target.value)}><option value="">{t('aiModels.none')}</option>{value&&!listed&&<option value={value} disabled>{value}</option>}{q.data.models.map(m=><option key={m.name}>{m.name}</option>)}</select>
 <p className="note">{t('semantic.digest')}: <span className="mono wrap">{q.data.settings.digest||'—'}</span></p>
 <div className="actions"><button disabled={sending||(draft==null&&value==='')|| (!!value&&!q.data.runtime_up)}>{t('common.save')}</button><button type="button" className="ghost" disabled={sending} onClick={()=>void q.refetch()}>{t('aiModels.refresh')}</button></div>
 </form>}{error&&<p role="alert">{error}</p>}</Panel>;
}
