import {useEffect,useMemo,useState} from 'react';
import {useTranslation} from 'react-i18next';
import {graphPeriodError,timelineBins,type GraphTimelineData} from './graphTimeline';
export default function GraphTimeline({data,from,to,busy,error,onChange}:{data?:GraphTimelineData;from:string;to:string;busy:boolean;error?:string;onChange:(from:string,to:string)=>void}){
 const {t}=useTranslation();const [start,setStart]=useState(from),[end,setEnd]=useState(to);
 useEffect(()=>{setStart(from);setEnd(to);},[from,to]);
 const bins=useMemo(()=>data?timelineBins(data):[],[data]);const max=Math.max(1,...bins.map(b=>b.count));
 const position=end?Math.max(0,bins.reduce((last,b,i)=>b.date<=end?i:last,0)):Math.max(0,bins.length-1);
 const invalid=graphPeriodError(start,end);
 const move=(offset:number)=>{const next=Math.max(0,Math.min(bins.length-1,position+offset));if(bins[next]){const upper=bins[next].end;onChange(start&&start<=upper?start:'',upper);}};
 return <section className="graph-timeline" aria-label={t('graphTime.title')}>
 <div className="graph-time-head"><strong>{t('graphTime.title')}</strong><span className="note">{t('graphTime.utc')}</span>{busy&&<span role="status">{t('graphTime.loading')}</span>}</div>
 <p className="note">{t('graphTime.note')}</p>
 {error&&<p role="alert">{error}</p>}
 {data&&<p className="note">{t('graphTime.counts',{n:data.total_edges,estimated:data.estimated_edges})}</p>}
 {!!bins.length&&<><div className="graph-time-bars" aria-hidden="true">{bins.map(b=><span key={b.date} title={`${b.date}: ${b.count}`} style={{height:`${Math.max(3,100*b.count/max)}%`,opacity:(!start||b.end>=start)&&(!end||b.date<=end)?1:.2}}/>)}</div>
 <label htmlFor="graph-time-slider">{t('graphTime.slider')}</label><input id="graph-time-slider" type="range" min={0} max={Math.max(0,bins.length-1)} value={position} disabled={busy||bins.length<2} onChange={e=>{const upper=bins[Number(e.target.value)].end;setEnd(upper);if(start>upper)setStart('');}}/>
 <p className="note">{t('graphTime.bounds',{from:data?.min,to:data?.max})}</p></>}
 <form className="graph-time-form" onSubmit={e=>{e.preventDefault();if(!invalid)onChange(start,end);}}>
 <label>{t('graphTime.from')}<input type="date" value={start} disabled={busy} onChange={e=>setStart(e.target.value)}/></label>
 <label>{t('graphTime.to')}<input type="date" value={end} disabled={busy} onChange={e=>setEnd(e.target.value)}/></label>
 <button type="submit" disabled={busy||invalid}>{t('graphTime.apply')}</button><button type="button" className="ghost" disabled={busy||!bins.length||position===0} onClick={()=>move(-1)}>{t('graphTime.previous')}</button><button type="button" className="ghost" disabled={busy||!bins.length||position>=bins.length-1} onClick={()=>move(1)}>{t('graphTime.next')}</button>
 <button type="button" className="ghost" disabled={busy||!from&&!to} onClick={()=>onChange('','')}>{t('graphTime.all')}</button>
 </form>{invalid&&<p role="alert">{t('graphTime.invalid')}</p>}
 </section>;
}
