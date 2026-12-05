import {test,expect} from '@playwright/test';
import {readFileSync} from 'node:fs';
const suite=JSON.parse(readFileSync(new URL('../../evaluation/suite.v1.json',import.meta.url),'utf8'));
test('администратор оценивает отдельную модель, читает отчёт и сравнивает текст на трёх языках',async({page})=>{
 const launches:unknown[]=[];
 await page.route('**/api/v1/**',async route=>{
  const path=new URL(route.request().url()).pathname.replace('/api/v1','');let data:object={};
  const job={id:21,model:'test:small',task:'complaints',state:'succeeded',progress:{completed:12,total:12},created_at:'2026-12-03 12:00:00',result:{report:{task:'complaints',model:'test:small',model_digest:'a'.repeat(64),suite_version:suite.version,by_language:{ru:{cases:6,contract_valid:6,indicator_recall:1,indicator_precision:1},kk:{cases:6,contract_valid:6,indicator_recall:1,indicator_precision:1}},cases:[{id:'ru-sms',language:'ru',contract_valid:true,answer:suite.cases[0].reference}]}}};
  if(path==='/me')data={user:{id:1,username:'admin',role:'admin',must_enroll_2fa:false}};
  else if(path==='/services')data={services:[]};
  else if(path==='/settings/ai/evaluation'){
   if(route.request().method()==='POST'){expect(route.request().headers()['x-requested-with']).toBe('tip');launches.push(route.request().postDataJSON());data={job_id:21};}else data={suite,local_runtime:true};
  }else if(path==='/settings/ai')data={models:[{name:'test:small',size:1}],selected_model:'production:small',runtime_configured:true,runtime_up:true};
  else if(path==='/settings/semantic')data={settings:{model:'',digest:'',revision:1},models:[],runtime_up:true};
  else if(path==='/settings/ai/models')data={busy:false,catalog:[],jobs:[]};
  else if(path==='/settings/osint')return route.fulfill({status:503,json:{success:false,error:{code:'test',message:'Не участвует в проверке'}}});
  else if(path==='/settings/collector')return route.fulfill({status:503,json:{success:false,error:{code:'test',message:'Не участвует в проверке'}}});
  else if(path==='/jobs')data={jobs:[job]};
  else if(path==='/jobs/21')data={job};
  else data={items:[],unread:0};
  await route.fulfill({json:{success:true,...data}});
 });
 await page.goto('/#/settings');const panel=page.locator('section.panel').filter({has:page.locator('.ph').getByText('Оценка моделей',{exact:true})});await expect(panel).toBeVisible();
 await panel.getByLabel('Оцениваемая установленная модель',{exact:true}).selectOption('test:small');await panel.getByRole('button',{name:'Запустить оценку',exact:true}).click();expect(launches).toEqual([{model:'test:small',task:'complaints'}]);
 await expect(panel.getByRole('rowheader',{name:'Прошли формат и проверку цитат',exact:true})).toBeVisible();await expect(panel).toContainText('6');
 const download=page.waitForEvent('download');await panel.getByRole('button',{name:'Скачать JSON',exact:true}).click();expect((await download).suggestedFilename()).toBe('evaluation-21.json');
 await panel.getByText('Сравнение расшифровки речи',{exact:true}).click();await panel.getByLabel('Эталон для записи',{exact:true}).selectOption('kk-sms');await panel.getByLabel('Исходная расшифровка',{exact:true}).fill(suite.speech_references.find((r:{id:string})=>r.id==='kk-sms').text);await panel.getByRole('button',{name:'Сравнить тексты',exact:true}).click();await expect(panel).toContainText('WER: 0.0% · CER: 0.0%');
 await page.reload();await page.getByLabel('Последние оценки',{exact:true}).selectOption('21');await expect(page.getByRole('rowheader',{name:'Прошли формат и проверку цитат',exact:true})).toBeVisible();
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.locator('.ph').getByText('Model evaluation',{exact:true})).toBeVisible();await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.locator('.ph').getByText('Модельдерді бағалау',{exact:true})).toBeVisible();await page.screenshot({path:test.info().outputPath('model-evaluation.png'),fullPage:true});
});
