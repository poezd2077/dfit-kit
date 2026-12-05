import {test,expect,type Page} from '@playwright/test';
async function fixture(page:Page){
 const state={queries:[] as string[]};
 await page.route('**/api/v1/**',async route=>{
  const url=new URL(route.request().url()),path=url.pathname.replace('/api/v1','');
  let data:unknown;
  if(path==='/me')data={user:{id:1,username:'test',role:'investigator',must_enroll_2fa:false}};
  else if(path==='/graph/timeline')data={min:'2026-12-01',max:'2026-12-03',total_edges:3,estimated_edges:1,bucket_days:1,buckets:[{date:'2026-12-01',count:1,estimated:1},{date:'2026-12-02',count:1,estimated:0},{date:'2026-12-03',count:1,estimated:0}]};
  else if(path==='/graph'){
   state.queries.push(url.search);const until=url.searchParams.get('to')??'2026-12-03';const start=url.searchParams.get('from')??'2026-12-01';
   const rows=[1,2,3].filter(n=>`2026-12-0${n}`>=start&&`2026-12-0${n}`<=until);
   data={nodes:[...rows.map(n=>({id:'i:'+n,kind:'incident',ref:n,label:'Инцидент '+n,status:'open',network:1})),...(rows.length?[{id:'x:domain:shared.test',kind:'indicator',type:'domain',label:'shared.test',degree:rows.length}]:[])],edges:rows.map(n=>({source:'i:'+n,target:'x:domain:shared.test',observed_at:`2026-12-0${n} 12:00:00`,time_estimated:n===1})),truncated:false};
  }else if(path==='/networks')data={networks:[{id:1,title:'Связанная группа',incidents:3,open:3}],bridges:[]};
  else data={items:[],unread:0};
  return route.fulfill({json:{success:true,...data as object}});
 });return state;
}
test('ползунок не делает лишних запросов, период сохраняется с фильтрами и работает в 2D/3D',async({page})=>{
 const state=await fixture(page);await page.goto('/#/graph?net=1');const timeline=page.getByRole('region',{name:'Временная шкала связей',exact:true});await expect(timeline).toBeVisible();await expect(timeline).toContainText('с приблизительной датой: 1');
 const before=state.queries.length;await expect(timeline.getByRole('slider',{name:'Связи по дату',exact:true})).toBeEnabled();await timeline.getByRole('slider',{name:'Связи по дату',exact:true}).focus();await timeline.getByRole('slider',{name:'Связи по дату',exact:true}).press('Home');expect(state.queries).toHaveLength(before);await expect(timeline.getByLabel('Конец периода (включительно)',{exact:true})).toHaveValue('2026-12-01');
 await timeline.getByRole('button',{name:'Показать период',exact:true}).click();await expect(page).toHaveURL(/to=2026-12-01/);await expect.poll(()=>state.queries.length).toBeGreaterThan(before);await expect(page.locator('.shown')).toContainText('1');await expect(page.locator('#gf-min')).toHaveValue('1');
 await page.locator('#gf-status').selectOption('open');await expect(page).toHaveURL(/to=2026-12-01/);await page.reload();await expect(page.getByLabel('Конец периода (включительно)',{exact:true})).toHaveValue('2026-12-01');
 await page.getByRole('button',{name:'3D',exact:true}).click();await expect(page.getByTestId('graph-3d').locator('canvas')).toBeVisible();await timeline.getByRole('button',{name:'Следующий шаг',exact:true}).click();await expect(page).toHaveURL(/to=2026-12-02/);await expect(page.getByTestId('graph-3d').locator('canvas')).toBeVisible();
 await timeline.getByLabel('Начало периода (необязательно)',{exact:true}).fill('2026-12-03');await expect(timeline.getByRole('alert')).toContainText('начало периода');await expect(timeline.getByRole('button',{name:'Показать период',exact:true})).toBeDisabled();
 await timeline.getByRole('button',{name:'Весь период',exact:true}).click();await expect(page).not.toHaveURL(/to=/);await expect(page).toHaveURL(/net=1/);
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.getByRole('region',{name:'Link timeline',exact:true})).toBeVisible();await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.getByRole('region',{name:'Байланыстардың уақыт шкаласы',exact:true})).toBeVisible();await page.screenshot({path:test.info().outputPath('graph-timeline.png')});
});
