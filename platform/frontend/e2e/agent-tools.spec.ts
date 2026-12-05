import {test,expect} from '@playwright/test';
test('инструменты, предложения связей и API-диагностика источников',async({page})=>{
 let diagnostics=0;
 await page.route('**/api/v1/**',async route=>{
  const path=new URL(route.request().url()).pathname.replace('/api/v1','');let data:object={items:[],unread:0};
  if(path==='/me')data={user:{id:1,username:'analyst',role:'admin',must_enroll_2fa:false}};
  else if(path==='/assistant/tools')data={catalog:{tools:[{tool:'search'},{tool:'read'},{tool:'relationships'}],limits:{calls:3,model_calls:2,context_chars:6000}}};
  else if(path==='/assistant/threads')data={threads:[{id:7,title:'Сравнение карточек'}]};
  else if(path==='/assistant/threads/7')data={messages:[{job_id:10,message:'Найди возможные связи',state:'succeeded',available:true,result:{answer:'Есть совпавший индикатор, связь требует проверки.',model:'test:tools',citations:[],limitations:[],sources:[],tool_steps:[{tool:'read',status:'ok',sources:1},{tool:'relationships',status:'ok',sources:3}],relations:[{source_incident_id:1,incident_id:2,shared:[{reason:'exact',value:'example.invalid'}]}]}}]};
  else if(path==='/jobs')data={jobs:[]};
  else if(path==='/indicator')data={indicator:{type:'domain',value:'example.org',sha256:'a'.repeat(64)},incidents:[],related:[],enrichment:null,osint:{offline:null,mentions:{findings:[{module:'public.apis',attribute:'dns.public',value:{records:[{data:'192.0.2.1'}]},source:'Google Public DNS',url:'https://dns.google/resolve?name=example.org',evidence:'Ответ публичного DNS',observed_at:'2026-12-04',confidence:'confirmed'}],coverage:[],limitations:[],errors:[],ran:['public.apis'],skipped:[],hidden_ephemeral:0},mentions_by:'test',mentions_at:'2026-12-04'}};
  else if(path==='/graph')data={nodes:[],edges:[],truncated:false};
  else if(path==='/settings/osint')data={service_up:true,phones:1,offline_checked:1,mentions_checked:0,mentions_today:0,daily_limit:10,candidates:0,mentions_available:false,mentions_reason:'Провайдер не настроен',mentions_enabled:false,min_incidents:1};
  else if(path==='/settings/osint/diagnostics'){expect(route.request().postDataJSON()).toEqual({});expect(route.request().headers()['x-requested-with']).toBe('tip');diagnostics++;data={checks:[{source:'dns',ok:true,status:200},{source:'searxng',ok:false,status:null,error:'dns_or_connection_or_timeout'}],target_data_sent:false};}
  else if(path==='/settings/collector')return route.fulfill({status:503,json:{success:false,error:{code:'test',message:'Не участвует'}}});
  else if(path==='/settings/ai')data={models:[],selected_model:null,runtime_up:false,runtime_configured:true};
  else if(path==='/settings/semantic')data={settings:{model:'',digest:'',revision:1},models:[],runtime_up:false};
  else if(path==='/settings/ai/models')data={catalog:[],jobs:[],busy:false};
  else if(path==='/settings/ai/evaluation')return route.fulfill({status:503,json:{success:false,error:{code:'test',message:'Не участвует'}}});
  await route.fulfill({json:{success:true,...data}});
 });
 await page.goto('/#/assistant');await page.getByText('Доступные инструменты API',{exact:true}).click();await expect(page.locator('.agent-tools-summary')).toContainText('Поиск возможных связей');
 await page.getByRole('button',{name:'Сравнение карточек',exact:true}).click();await expect(page.locator('.agent-relations')).toContainText('автоматически не изменены');await expect(page.locator('.agent-relations').getByRole('link',{name:'#2',exact:true})).toHaveAttribute('href','#/incidents/2');await page.getByText('Использованные инструменты',{exact:true}).click();await expect(page.locator('.agent-tool-trace')).toContainText('Поиск возможных связей');
 await page.screenshot({path:test.info().outputPath('agent-api-tools.png'),fullPage:true});
 await page.getByRole('navigation').getByRole('link',{name:'Настройки',exact:true}).click();await page.getByRole('button',{name:'Проверить доступ к источникам',exact:true}).click();await expect.poll(()=>diagnostics).toBe(1);await expect(page.locator('.source-diagnostics')).toContainText('HTTP 200');await expect(page.locator('.source-diagnostics')).toContainText('Ошибка DNS');
 await page.goto('/#/indicator/domain/example.org');await expect(page.getByRole('link',{name:'Google Public DNS',exact:true})).toBeVisible();await expect(page.locator('.mentions')).toContainText('192.0.2.1');await page.getByRole('navigation').getByRole('link',{name:'Настройки',exact:true}).click();
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.getByRole('button',{name:'Check source connectivity',exact:true})).toBeVisible();await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.getByRole('button',{name:'Дереккөздерге қосылуды тексеру',exact:true})).toBeVisible();
});
