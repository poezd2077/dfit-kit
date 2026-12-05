// Слова и буквы сравниваются после NFKC, приведения регистра и удаления пунктуации.
function normalized(text:string){return text.normalize('NFKC').toLocaleLowerCase().replace(/[^\p{L}\p{N}\s]/gu,' ').replace(/\s+/g,' ').trim();}
function distance(a:string[],b:string[]){let prev=Array.from({length:b.length+1},(_,i)=>i);for(let i=1;i<=a.length;i++){const row=[i];for(let j=1;j<=b.length;j++)row[j]=Math.min(row[j-1]+1,prev[j]+1,prev[j-1]+(a[i-1]===b[j-1]?0:1));prev=row;}return prev[b.length];}
export function speechScore(reference:string,hypothesis:string){
 if(reference.length>2000||hypothesis.length>2000)throw new Error('limit');
 const r=normalized(reference),h=normalized(hypothesis);if(!r)throw new Error('empty');
 const rw=r.split(' '),hw=h?h.split(' '):[],rc=Array.from(r.replace(/ /g,'')),hc=Array.from(h.replace(/ /g,''));
 const wordErrors=distance(rw,hw),characterErrors=distance(rc,hc);
 return {word_errors:wordErrors,reference_words:rw.length,wer:wordErrors/rw.length,character_errors:characterErrors,reference_characters:rc.length,cer:characterErrors/rc.length};
}
