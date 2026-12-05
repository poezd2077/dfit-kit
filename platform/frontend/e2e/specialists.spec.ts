import {test,expect,type Page} from '@playwright/test';
async function fixture(page:Page,enabled=true){
 const state={plan:null as null|Record<string,unknown>,run:false,decision:null as string|null,stale:false,starts:0};
 await page.route('**/api/v1/**',async route=>{
  const req=route.request(),url=new URL(req.url()),path=url.pathname.replace('/api/v1','');let data:object={};
  const result={plan_id:31,model:'test:specialist',model_digest:'d'.repeat(64),result:{facts:[{text:'<img src=x onerror=alert(1)>',source:'I1_S2',quote:'shared22.invalid'}],hypotheses:[],next_steps:[],limitations:['Требуется проверка']},sources:[],review:state.decision?{decision:state.decision,created_at:'2026-12-03 12:00:00'}:null};
  const job={id:42,plan_id:31,state:'succeeded',result:state.stale?{stale:true}:result,error:null};
  if(path==='/me')data={user:{id:1,username:'test',role:'investigator',must_enroll_2fa:false,permissions:['incidents.view','data.personal','jobs.view','ai.use','indicators.view','networks.view','findings.view','reports.export',...(enabled?['specialists.use','specialists.network','specialists.collector','specialists.report','specialists.review']:[])]}};
  else if(path==='/specialists/plans'&&req.method()==='POST'){expect(req.headers()['x-requested-with']).toBe('tip');state.plan={id:31,...req.postDataJSON(),model:'test:specialist',source_hash:'snapshot',expired:false,expires_at:'2026-12-04 12:00:00',created_at:'2026-12-03 12:00:00'};data={plan_id:31};}
  else if(path==='/specialists/plans')data={plans:state.plan?[state.plan]:[]};
  else if(path==='/specialists/plans/31')data={plan:state.plan,stale:state.stale,sources:state.stale?null:[{id:'I1_S2',record_id:1,tool:'complaint',text:'Ссылка shared22.invalid'}],journal:[{action:'planned',created_at:'2026-12-03 12:00:00',job_id:null}]};
  else if(path==='/specialists/plans/31/run'){expect(req.postDataJSON()).toEqual({source_hash:'snapshot'});state.starts++;state.run=true;data={job_id:42};}
  else if(path==='/specialists/plans/31/review'){expect(req.postDataJSON()).toEqual({job_id:42,decision:'approve'});state.decision='approve';}
  else if(path.endsWith('/export/json'))return route.fulfill({contentType:'application/json',body:JSON.stringify({schema:'tip-specialist-review-v1',reviewed_draft:true}),headers:{'Content-Disposition':'attachment; filename="specialist-42.json"'}});
  else if(path.endsWith('/export/pdf'))return route.fulfill({contentType:'application/pdf',body:'%PDF-test',headers:{'Content-Disposition':'attachment; filename="ai-report-42.pdf"'}});
  else if(path==='/jobs')data={jobs:state.run&&url.searchParams.get('kind')==='specialist_agent'?[job]:[]};
  else if(path==='/jobs/42')data={job};
  else if(path==='/graph')data={nodes:[],edges:[]};
  else if(path==='/incidents/1')data={incident:{id:1,title:'Жалоба',description:'Ссылка shared22.invalid',status:'open',tags:[],priority:'normal',created_at:'2026-12-03',created_by:'test',assignee:null,due_date:null},indicators:[],matches:[],timeline:[],network:null,threat:null};
  else if(path==='/networks/1')data={network:{id:1,title:'Сеть',incidents:2,open:2},incidents:[{id:1,title:'Первая жалоба',status:'open',created_at:'2026-12-03'},{id:2,title:'Вторая жалоба',status:'open',created_at:'2026-12-03'}],indicators:[],graph:{nodes:[],edges:[]},source:'core',summary:null};
  else if(path==='/findings')data={findings:[{id:7,source:'feed:test',type:'domain',value:'shared22.invalid',context:'Сохранённая публикация',url:null,matched:null,known:false,seen:1,status:'new',first_seen:'2026-12-03',last_seen:'2026-12-03',incident_id:null,reviewer:null,comment:''}],counts:{new:1},sources:[],total:1};
  else data={items:[],unread:0,staff:[]};await route.fulfill({json:{success:true,...data}});
 });return state;
}
for(const [topic,path,title] of [['network','/#/networks/1','Агент сети'],['collector','/#/findings','Агент находок Collector'],['report','/#/incidents/1','Агент черновика отчёта']] as const){
 test(`${topic}: состав, согласование, проверка и выгрузка`,async({page})=>{
  const state=await fixture(page);await page.goto(path);const panel=page.locator('section.panel').filter({has:page.locator('.ph').getByText(title,{exact:true})});await panel.getByText('Открыть специалиста',{exact:true}).click();
  if(topic==='network'){await panel.getByLabel('#1 · Первая жалоба',{exact:true}).check();await panel.getByLabel('#2 · Вторая жалоба',{exact:true}).check();}if(topic==='collector')await panel.getByLabel('#7 · domain: shared22.invalid',{exact:true}).check();
  await panel.getByRole('button',{name:'Подготовить план',exact:true}).click();await expect(panel.getByRole('heading',{name:'План #31',exact:true})).toBeVisible();expect(state.starts).toBe(0);expect(state.plan?.topic).toBe(topic);
  await expect(panel.getByRole('button',{name:'Подтвердить план и запустить',exact:true})).toBeDisabled();await panel.getByLabel('Разрешаю этот план и передачу показанных источников настроенной модели',{exact:true}).check();await panel.getByRole('button',{name:'Подтвердить план и запустить',exact:true}).click();await expect(panel).toContainText('<img src=x onerror=alert(1)>');await expect(panel.locator('img')).toHaveCount(0);
  await expect(panel.getByRole('button',{name:'Скачать JSON',exact:true})).toBeDisabled();await expect(panel.getByRole('button',{name:'Одобрить проверенный обзор',exact:true})).toBeDisabled();await panel.getByLabel('Я проверил все разделы и сопоставил их с источниками',{exact:true}).check();await panel.getByRole('button',{name:'Одобрить проверенный обзор',exact:true}).click();await expect(panel).toContainText('Обзор проверен и одобрен для выгрузки');
  const dl=page.waitForEvent('download');await panel.getByRole('button',{name:'Скачать JSON',exact:true}).click();expect((await dl).suggestedFilename()).toBe('specialist-42.json');if(topic==='report'){const pdf=page.waitForEvent('download');await panel.getByRole('button',{name:'Скачать проверенный ИИ-черновик PDF',exact:true}).click();expect((await pdf).suggestedFilename()).toBe('ai-report-42.pdf');}
  await page.reload();await panel.getByText('Открыть специалиста',{exact:true}).click();await expect(panel).toContainText('Обзор проверен и одобрен для выгрузки');state.stale=true;await panel.getByRole('button',{name:'Обновить',exact:true}).click();await expect(panel.getByRole('button',{name:'Скачать JSON',exact:true})).toHaveCount(0);
  await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.locator('.ph').getByText(topic==='network'?'Network agent':topic==='collector'?'Collector findings agent':'Report draft agent',{exact:true})).toBeVisible();await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await page.screenshot({path:test.info().outputPath(`${topic}-specialist.png`),fullPage:true});
 });
}
test('отсутствие права закрывает все три панели',async({page})=>{await fixture(page,false);for(const path of ['/#/networks/1','/#/findings','/#/incidents/1']){await page.goto(path);await expect(page.getByText('Открыть специалиста',{exact:true})).toHaveCount(0);}});
