import {test,expect,type Page} from '@playwright/test';
async function fixture(page:Page,role='investigator'){
 const state={planned:false,run:false,approved:0,decisions:[] as {job_id:number;index:number;decision:string}[],stale:false};
 const description='Получил ссылку https://case.invalid/a';
 await page.route('**/api/v1/**',async route=>{
  const req=route.request(),url=new URL(req.url()),path=url.pathname.replace('/api/v1','');let data:object={};
  const plan={id:5,tools:['indicators'],language:'ru',model:'test:agent',source_hash:'source-version',expires_at:'2026-12-04 12:00:00',expired:false};
  const job={id:9,plan_id:5,state:'succeeded',result:state.stale?{stale:true}:{plan_id:5,sources:[{id:'S2',tool:'complaint',text:description}],result:{facts:[{text:'<img src=x onerror=alert(1)>',source:'S2',quote:description}],hypotheses:[],next_steps:[],indicators:[{type:'url',value:'https://case.invalid/a',source:'S2',quote:'https://case.invalid/a'}],limitations:['Нужна проверка']}},error:null};
  if(path==='/me')data={user:{id:1,username:'test',role,permissions:role==='user'?['incidents.view']:['incidents.view','data.personal','agent.use','agent.apply','ai.use','jobs.view','indicators.view','indicators.manage'],must_enroll_2fa:false}};
  else if(path==='/incidents/1')data={incident:{id:1,title:'Жалоба',description,status:'open',tags:[],priority:'normal',assignee:null,due_date:null,created_at:'2026-12-03',created_by:'test'},indicators:[],matches:[],timeline:[],network:null,threat:null};
  else if(path==='/incidents/1/agent'){
   if(req.method()==='POST'){expect(req.headers()['x-requested-with']).toBe('tip');expect(req.postDataJSON()).toEqual({language:'ru',tools:['indicators']});state.planned=true;data={plan_id:5};}
   else data={plans:state.planned?[{id:5,created_at:'2026-12-03 12:00:00'}]:[],tools:['indicators','saved_osint']};
  }else if(path==='/incidents/1/agent/5')data={plan,stale:state.stale,sources:state.stale?null:[{id:'S2',tool:'complaint',text:description}],journal:[{action:'planned',created_at:'2026-12-03 12:00:00',job_id:null}],decisions:state.decisions};
  else if(path==='/incidents/1/agent/5/run'){expect(req.postDataJSON()).toEqual({source_hash:'source-version'});state.approved++;state.run=true;data={job_id:9};}
  else if(path==='/incidents/1/agent/5/decisions'){const body=req.postDataJSON();expect(body).toEqual({job_id:9,proposal_index:0,decision:'accept'});state.decisions.push({job_id:9,index:0,decision:'accept'});data={added:true};}
  else if(path==='/jobs')data={jobs:url.searchParams.get('kind')==='incident_agent'&&state.run?[job]:[]};
  else if(path==='/jobs/9')data={job};
  else if(path==='/graph')data={nodes:[],edges:[]};
  else if(path.endsWith('/similar'))data={configured:false};
  else data={items:[],unread:0,staff:[],materials:[],images:[],requests:[]};
  await route.fulfill({json:{success:true,...data}});
 });return state;
}
const agent=(page:Page)=>page.locator('section.panel').filter({has:page.locator('.ph').getByText('Агент по инциденту',{exact:true})});
test('план подтверждается до запуска, предложение — отдельно; история и безопасный текст',async({page})=>{
 const state=await fixture(page);await page.goto('/#/incidents/1');const p=agent(page);await p.getByText('Открыть агента',{exact:true}).click();expect(state.approved).toBe(0);
 await p.getByLabel('Прочитать сохранённые индикаторы',{exact:true}).check();await p.getByRole('button',{name:'Подготовить план',exact:true}).click();await expect(p.getByRole('heading',{name:'План #5',exact:true})).toBeVisible();
 await expect(p.getByRole('button',{name:'Подтвердить план и запустить',exact:true})).toBeDisabled();expect(state.approved).toBe(0);
 await p.getByLabel('Разрешаю этот план и передачу показанных источников настроенной модели',{exact:true}).check();await p.getByRole('button',{name:'Подтвердить план и запустить',exact:true}).click();await expect(p).toContainText('<img src=x onerror=alert(1)>');await expect(p.locator('img')).toHaveCount(0);expect(state.decisions).toEqual([]);
 await p.getByRole('button',{name:'Подтвердить добавление',exact:true}).click();await expect(p).toContainText('Добавление подтверждено');expect(state.approved).toBe(1);
 await page.reload();await agent(page).getByText('Открыть агента',{exact:true}).click();await expect(agent(page)).toContainText('Добавление подтверждено');
 state.stale=true;await agent(page).getByRole('button',{name:'Обновить',exact:true}).click();await expect(agent(page)).toContainText('План истёк или материалы изменились');await expect(agent(page).getByRole('button',{name:'Подтвердить добавление',exact:true})).toHaveCount(0);
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.locator('.ph').getByText('Incident agent',{exact:true})).toBeVisible();await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.locator('.ph').getByText('Инцидент агенті',{exact:true})).toBeVisible();await page.screenshot({path:test.info().outputPath('incident-agent.png'),fullPage:true});
});
test('обычный пользователь не видит агента',async({page})=>{await fixture(page,'user');await page.goto('/#/incidents/1');await expect(agent(page)).toHaveCount(0);});
