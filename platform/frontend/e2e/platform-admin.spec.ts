import {test,expect} from '@playwright/test';
test('реестр: добавить, изменить, отключить, прочитать логи и удалить',async({page})=>{
 let service:{id:number;name:string;url:string;api_version:string;enabled:boolean;revision:number;status:string}|null=null;
 await page.route('**/api/v1/**',async route=>{const req=route.request(),path=new URL(req.url()).pathname.replace('/api/v1','');let data:object={items:[],unread:0};
 if(path==='/me')data={user:{id:1,username:'admin',role:'admin',must_enroll_2fa:false}};
 else if(path==='/services'&&req.method()==='POST'){expect(req.headers()['x-requested-with']).toBe('tip');service={id:9,...req.postDataJSON(),enabled:true,revision:1,status:'unknown'};data={service_id:9};}
 else if(path==='/services')data={services:service?[service]:[]};
 else if(path==='/services/9'&&req.method()==='PUT'){expect(req.postDataJSON().expected_revision).toBe(service!.revision);service={...service!,...req.postDataJSON(),revision:service!.revision+1};}
 else if(path==='/services/9'&&req.method()==='DELETE'){service=null;}
 else if(path==='/services/9/logs')data={entries:[{id:1,event:'health.ok',status:200,duration_ms:12,created_at:'2026-12-04 12:00:00'}]};
 await route.fulfill({json:{success:true,...data}});
 });
 await page.goto('/#/services');await expect(page.getByRole('navigation').getByRole('link',{name:'Настройки',exact:true})).toBeVisible();
 await page.getByLabel('Имя',{exact:true}).fill('example-service');await page.getByLabel('Адрес',{exact:true}).fill('http://127.0.0.1:9001');await page.getByRole('button',{name:'Добавить',exact:true}).click();
 const row=page.getByRole('row').filter({hasText:'example-service'});await expect(row).toBeVisible();
 await row.getByRole('button',{name:'Редактировать',exact:true}).click();await page.getByLabel('Адрес',{exact:true}).fill('http://127.0.0.1:9002');await page.getByRole('button',{name:'Сохранить',exact:true}).click();await expect(row).toContainText('9002');
 await row.getByRole('button',{name:'Отключить',exact:true}).click();await expect(row).toContainText('Выключено');await page.reload();await expect(row).toContainText('Выключено');await row.getByRole('button',{name:'Включить',exact:true}).click();await expect(row).toContainText('Включено');
 await row.getByRole('button',{name:'Логи',exact:true}).click();await expect(page.getByRole('log')).toContainText('health.ok');
 await row.getByRole('button',{name:'Удалить',exact:true}).click();const panel=page.locator('section.panel').filter({hasText:'Саморегистрация не восстановит его.'});await panel.getByRole('button',{name:'Удалить',exact:true}).click();await expect(row).toHaveCount(0);
});
test('диалог с агентом, источники, обновление страницы и отзыв доступа',async({page})=>{
 let sent=false,hidden=false;await page.route('**/api/v1/**',async route=>{const req=route.request(),path=new URL(req.url()).pathname.replace('/api/v1','');let data:object={items:[],unread:0};
 if(path==='/me')data={user:{id:1,username:'analyst',role:'investigator',must_enroll_2fa:false}};
 else if(path==='/assistant/threads'&&req.method()==='POST')data={thread_id:7};
 else if(path==='/assistant/threads')data={threads:sent?[{id:7,title:'Проверь схему'}]:[]};
 else if(path==='/assistant/threads/7/messages'){expect(req.postDataJSON()).toEqual({message:'Проверь схему',search:'#321',language:'ru'});sent=true;data={job_id:8};}
 else if(path==='/assistant/threads/7')data={messages:[{job_id:8,message:'Проверь схему',state:'succeeded',available:!hidden,error:null,result:hidden?null:{answer:'Нужна проверка источников.',model:'test:local',citations:[{source:'incident:321',quote:'Сохранённая жалоба'}],limitations:['Это гипотеза'],sources:[{id:'incident:321',path:'/incidents/321',text:'Сохранённая жалоба'}]}}]};
 await route.fulfill({json:{success:true,...data}});
 });
 await page.goto('/#/assistant');await page.getByLabel('Поисковые слова или ID (необязательно)').fill('#321');await page.getByLabel('Сообщение агенту',{exact:true}).fill('Проверь схему');await page.getByRole('button',{name:'Отправить',exact:true}).click();await expect(page.locator('.assistant-answer')).toContainText('Нужна проверка источников.');await expect(page.getByRole('link',{name:'incident:321',exact:true})).toHaveAttribute('href','#/incidents/321');
 await page.reload();await page.locator('.assistant-threads').getByRole('button',{name:'Проверь схему',exact:true}).click();await expect(page.locator('.assistant-answer')).toContainText('Нужна проверка источников.');
 await page.screenshot({path:test.info().outputPath('assistant-desktop.png'),fullPage:true});
 hidden=true;await page.reload();await page.locator('.assistant-threads').getByRole('button',{name:'Проверь схему',exact:true}).click();await expect(page.locator('.assistant-answer')).toContainText('Прежний ответ скрыт');await expect(page.locator('.assistant-answer')).not.toContainText('Сохранённая жалоба');
});
