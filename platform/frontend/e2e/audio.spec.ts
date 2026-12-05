import {test,expect,type Page} from '@playwright/test';
async function fixture(page:Page,canApply=true,running=false){
 const state={transcribed:false,reviewed:null as string|null,revision:1,applied:false,description:'Исходное описание',calls:0,reviewCalls:0,applyCalls:0,cancels:0};
 const transcript=()=>({id:5,language:'kk',revision:state.revision,duration:2,raw_text:'Бастапқы мәтін',reviewed_text:state.reviewed,segments:[{start:0,end:1.8,text:'Бастапқы мәтін'}],applied_at:state.applied?'2026-12-03':null,model_digest:'a'.repeat(64)});
 await page.route('**/api/v1/**',async route=>{
  const req=route.request(),url=new URL(req.url()),path=url.pathname.replace('/api/v1','');if(req.method()!=='GET')expect(req.headers()['x-requested-with']).toBe('tip');
  if(path==='/incidents/1/evidence/1/audio'&&req.method()==='POST'){expect(req.postDataJSON()).toEqual({language:'kk'});state.calls++;state.transcribed=!running;return route.fulfill({status:202,json:{success:true,job_id:21}});}
  if(path==='/incidents/1/evidence/1/audio/5'&&req.method()==='PUT'){expect(req.postDataJSON().expected_revision).toBe(state.revision);state.reviewed=req.postDataJSON().text;state.revision++;state.reviewCalls++;}
  if(path==='/incidents/1/evidence/1/audio/5/apply'){expect(req.postDataJSON()).toEqual({expected_revision:state.revision,expected_description:state.description});state.applyCalls++;state.applied=true;state.description+='\n\n'+state.reviewed;state.revision++;return route.fulfill({json:{success:true}});}
  if(path==='/jobs/21/cancel'){state.cancels++;return route.fulfill({json:{success:true}});}
  const data=path==='/me'?{user:{id:1,username:'test',role:'investigator',permissions:['incidents.view','data.personal','evidence.view','audio.use','jobs.view','jobs.cancel','ai.use',...(canApply?['audio.apply','incidents.edit']:[])],must_enroll_2fa:false}}
   :path==='/incidents/1'?{incident:{id:1,title:'Запись звонка',description:state.description,status:'open',priority:'normal',tags:[],created_by:'test',created_at:'2026-12-03'},indicators:[],matches:[],timeline:[],network:null,threat:null}
   :path==='/incidents/1/evidence'?{items:[{id:1,incident_id:1,filename:'call.wav',source:'Заявитель',source_url:null,received_date:'2026-12-03',archived_at:'2026-12-03',uploaded_by:'test',byte_size:100,sha256:'a'.repeat(64),audio_mime:'audio/wav'}],next_before:null}
   :path==='/audio/capabilities'?{available:true}
   :path==='/incidents/1/evidence/1/audio'?{transcripts:state.transcribed?[transcript()]:[]}
   :path==='/incidents/1/evidence/1/audio/5'?{transcript:transcript()}
   :path==='/jobs'?{jobs:state.calls&&url.searchParams.get('kind')==='audio_transcribe'?[{id:21,evidence_id:1}]:[]}
   :path==='/jobs/21'?{job:{state:state.cancels?'cancelled':running?'running':'succeeded',error:null,result:state.transcribed?{transcript:transcript()}:null}}
   :path==='/notifications'?{items:[],unread:0}:path==='/staff'?{staff:[]}:null;
  return route.fulfill(data?{json:{success:true,...data}}:{status:403,json:{success:false,error:{code:'forbidden',message:'Нет доступа'}}});
 });return state;
}
const archive=(page:Page)=>page.locator('section.panel').filter({has:page.getByText('Архив материалов',{exact:true})});
test('расшифровка, ручная проверка, однократное добавление и переход к разбору',async({page})=>{
 const state=await fixture(page);await page.goto('/#/incidents/1');const p=archive(page);await p.getByText('Открыть архив',{exact:true}).click();await expect(p.getByText('Расшифровка аудио',{exact:true})).toBeVisible();expect(state.calls).toBe(0);
 await p.getByLabel('Язык записи',{exact:true}).selectOption('kk');await p.getByRole('button',{name:'Расшифровать запись',exact:true}).click();const text=p.getByLabel('Текст для проверки и исправлений',{exact:true});await expect(text).toHaveValue('Бастапқы мәтін');expect(state.description).toBe('Исходное описание');
 await expect(p.getByRole('button',{name:'Добавить проверенный текст в описание',exact:true})).toBeDisabled();await text.fill('Проверенный текст');await p.getByRole('button',{name:'Подтвердить проверенный текст',exact:true}).click();await expect.poll(()=>state.reviewCalls).toBe(1);await expect(p.getByRole('button',{name:'Добавить проверенный текст в описание',exact:true})).toBeEnabled();
 await p.getByRole('button',{name:'Добавить проверенный текст в описание',exact:true}).click();await expect(p.getByText('Проверенный текст добавлен в описание. Повторного добавления не будет.',{exact:true})).toBeVisible();expect(state.applyCalls).toBe(1);expect(state.description).toContain('Исходное описание');
 await p.getByRole('button',{name:'Перейти к разбору жалобы моделью',exact:true}).click();await expect(page.locator('#ai-analysis-1 details')).toHaveAttribute('open','');
 await page.reload();await archive(page).getByText('Открыть архив',{exact:true}).click();await expect(archive(page).getByLabel('Текст для проверки и исправлений',{exact:true})).toHaveValue('Проверенный текст');expect(state.calls).toBe(1);
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.getByText('Audio transcription',{exact:true})).toBeVisible();await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.getByText('Аудионы мәтінге айналдыру',{exact:true})).toBeVisible();await page.screenshot({path:test.info().outputPath('audio-review.png')});
});
test('отмена не создаёт текста, право записи описания проверяется отдельно',async({page})=>{
 const state=await fixture(page,false,true);await page.goto('/#/incidents/1');const p=archive(page);await p.getByText('Открыть архив',{exact:true}).click();await p.getByLabel('Язык записи',{exact:true}).selectOption('kk');await p.getByRole('button',{name:'Расшифровать запись',exact:true}).click();await p.getByRole('button',{name:'Отменить задание',exact:true}).click();await expect.poll(()=>state.cancels).toBe(1);await expect(p.getByRole('status')).toContainText('Отменено');await expect(p.getByRole('button',{name:'Добавить проверенный текст в описание',exact:true})).toHaveCount(0);expect(state.applyCalls).toBe(0);
});
