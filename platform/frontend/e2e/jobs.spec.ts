import {test,expect,type Page} from '@playwright/test';
async function fixture(page:Page,admin=true){
 const state={status:'queued',cancels:0,revision:1,saves:0};
 const limits={revision:1,max_running:2,max_per_user:1,max_queued:200,max_user_queued:10,daily_jobs:100,daily_tokens:100000,daily_audio_seconds:1800,daily_embedding_chars:2000000,daily_download_gib:20,timeout_seconds:7500,history_days:30};
 const job=()=>({id:15,owner_id:1,kind:'complaint_analysis',incident_id:1,state:state.status,created_at:'2026-12-02 10:00:00',finished_at:null,progress:{},error:null,result:{model:'local:test',sources:[],result:{facts:[],hypotheses:[],indicators:[],techniques:[],limitations:[]}}});
 await page.route('**/api/v1/**',async route=>{
  const req=route.request(),path=new URL(req.url()).pathname.replace('/api/v1','');
  if(req.method()!=='GET')expect(req.headers()['x-requested-with']).toBe('tip');
  if(path==='/jobs/15/cancel'){state.cancels++;state.status='cancelled';return route.fulfill({json:{success:true}});}
  if(path==='/settings/jobs'&&req.method()==='PUT'){expect(req.postDataJSON().expected_revision).toBe(state.revision);state.revision++;state.saves++;return route.fulfill({json:{success:true,limits:{...limits,revision:state.revision}}});}
  const data=path==='/me'?{user:{id:1,username:'owner',role:admin?'admin':'investigator',must_enroll_2fa:false,...(!admin?{permissions:['jobs.view','ai.use','incidents.view','data.personal']}:{} )}}
   :path==='/jobs'?{jobs:[job()],next_before:null,usage:{jobs:1,tokens:900,download_bytes:0},limits}
   :path==='/jobs/15'?{job:job()}:path==='/settings/jobs'?{limits:{...limits,revision:state.revision}}:path==='/notifications'?{items:[],unread:0}:null;
  return route.fulfill(data?{json:{success:true,...data}}:{status:403,json:{success:false,error:{code:'forbidden',message:'Нет доступа'}}});
 });return state;
}
test('очередь, отмена, история после перезагрузки и лимиты',async({page})=>{
 const state=await fixture(page);await page.goto('/#/jobs');await expect(page.getByRole('heading',{name:'Задания',exact:true})).toBeVisible();await expect(page.getByRole('status').filter({hasText:'В очереди'})).toBeVisible();
 await page.getByRole('button',{name:'Отменить задание',exact:true}).click();await expect.poll(()=>state.cancels).toBe(1);await expect(page.getByRole('status').filter({hasText:'Отменено'})).toBeVisible();
 await page.reload();await expect(page.getByRole('status').filter({hasText:'Отменено'})).toBeVisible();await expect(page.getByRole('button',{name:'Отменить задание',exact:true})).toHaveCount(0);
 await page.getByRole('button',{name:'Результат',exact:true}).click();await expect(page.locator('pre')).toContainText('local:test');
 await page.getByLabel('Заданий в сутки на пользователя',{exact:true}).fill('50');await page.getByRole('button',{name:'Сохранить лимиты',exact:true}).click();await expect.poll(()=>state.saves).toBe(1);
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.getByRole('heading',{name:'Jobs',exact:true})).toBeVisible();await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.getByRole('heading',{name:'Тапсырмалар',exact:true})).toBeVisible();
 await page.screenshot({path:test.info().outputPath('jobs.png')});
});
test('страница заданий учитывает права на отмену и настройки',async({page})=>{
 await fixture(page,false);await page.goto('/#/jobs');await expect(page.getByRole('heading',{name:'Задания',exact:true})).toBeVisible();await expect(page.getByRole('button',{name:'Отменить задание',exact:true})).toHaveCount(0);await expect(page.getByRole('heading',{name:'Лимиты заданий',exact:true})).toHaveCount(0);
});
