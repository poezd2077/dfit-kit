export interface GraphTimelineData {min:string|null;max:string|null;total_edges:number;estimated_edges:number;bucket_days:number;buckets:{date:string;count:number;estimated:number}[]}
export function validGraphDate(value:string):boolean{
 if(!/^\d{4}-\d{2}-\d{2}$/.test(value)||value.startsWith('0000'))return false;
 const date=new Date(value+'T00:00:00Z');return Number.isFinite(date.getTime())&&date.toISOString().slice(0,10)===value;
}
export function graphPeriodError(from:string,to:string):boolean{return !!(from&&!validGraphDate(from)||to&&!validGraphDate(to)||from&&to&&from>to);}
const DAY=86400000;
export function timelineBins(data:GraphTimelineData):{date:string;end:string;count:number}[]{
 if(!data.min||!data.max||!validGraphDate(data.min)||!validGraphDate(data.max)||!Number.isInteger(data.bucket_days)||data.bucket_days<1)return [];
 const start=Date.parse(data.min+'T00:00:00Z'),end=Date.parse(data.max+'T00:00:00Z');const counts=new Map(data.buckets.map(b=>[b.date,b.count]));const result=[];
 for(let time=start;time<=end&&result.length<120;time+=data.bucket_days*DAY){const date=new Date(time).toISOString().slice(0,10);result.push({date,end:new Date(Math.min(end,time+(data.bucket_days-1)*DAY)).toISOString().slice(0,10),count:counts.get(date)??0});}
 return result;
}
