import {test,expect,type Page} from '@playwright/test';
async function fixture(page:Page,limited=false){
 const state={revision:2,overrides:{} as Record<string,boolean>,scopes:{incidents:null as string|null,requests:null as string|null},department:1,writes:[] as {path:string;body:Record<string,unknown>}[]};
 await page.route('**/api/v1/**',async(route)=>{
  const req=route.request(),path=new URL(req.url()).pathname.replace('/api/v1','');
  if(req.method()!=='GET'){
   const body=req.postDataJSON();expect(req.headers()['x-requested-with']).toBe('tip');state.writes.push({path,body});
   if(path==='/users/2/permissions'){state.overrides=body.overrides;if('incident_scope' in body)state.scopes={incidents:body.incident_scope,requests:body.request_scope};state.revision++;}
   if(path==='/users/2/department'){state.department=body.department_id;state.revision++;}
   if(path.endsWith('/assignment'))return route.fulfill({json:{success:true}});
  }
  const data=path==='/me'?{user:{id:1,username:limited?'reader':'owner',email:null,role:limited?'investigator':'admin',must_enroll_2fa:false,...(limited?{permissions:['incidents.view','requests.view','incidents.assign','requests.assign','departments.view'],incident_scope:'assigned',request_scope:'own',permissions_revision:1}:{})}}
   :path==='/users'?{users:[{id:1,username:'owner',role:'admin',email:null,created_at:'2026-12-02',permissions_revision:0},{id:2,username:'analyst',role:'investigator',email:null,created_at:'2026-12-02',department_id:state.department,permissions_revision:state.revision}]}
   :path==='/users/2/permissions'?{role:'investigator',revision:state.revision,overrides:state.overrides,permissions:[],scope_overrides:state.scopes,incident_scope:state.scopes.incidents??'all',request_scope:state.scopes.requests??'all'}
   :path==='/roles'?{roles:[]}:path==='/departments'?{departments:[{id:1,name:'Группа А',revision:1},{id:2,name:'Группа Б',revision:1}]}
   :path==='/staff'?{staff:[{id:1,username:'Сотрудник #1',role:'investigator'}]}
   :path==='/incidents/1'?{incident:{id:1,title:'Инцидент #1',description:'',status:'open',created_at:'2026-12-02',created_by:'',priority:'normal',tags:[],assignee_id:1,assignee:null,due_date:null,department_id:1},indicators:[{id:1,type:'phone',value:'+7777•••67',sha256:''}],matches:[],timeline:[],network:null,threat:null,restricted:true}
   :path==='/notifications'?{items:[],unread:0}:null;
  if(!data)return route.fulfill({status:403,json:{success:false,error:{code:'forbidden',message:'Нет доступа'}}});
  return route.fulfill({json:{success:true,...data}});
 });return state;
}
const editor=(page:Page)=>page.locator('section.panel').filter({has:page.getByText('Права доступа: analyst',{exact:true})});

test('области записей и запрет персональных данных сохраняются отдельно',async({page})=>{
 const state=await fixture(page);await page.goto('/#/users');await page.getByRole('row').filter({hasText:'analyst'}).getByRole('button',{name:'Права доступа',exact:true}).click();const p=editor(page);
 await p.getByLabel('Доступ к инцидентам',{exact:true}).selectOption('own');await p.getByLabel('Доступ к заявкам',{exact:true}).selectOption('assigned');expect(state.writes).toEqual([]);
 await p.getByRole('button',{name:'Сохранить',exact:true}).click();await expect(p.getByRole('status')).toContainText('Права сохранены');expect(state.scopes).toEqual({incidents:'own',requests:'assigned'});
 await p.locator('select[id="permission-data.personal"]').selectOption('deny');await p.getByRole('button',{name:'Сохранить',exact:true}).click();await expect.poll(()=>state.overrides['data.personal']).toBe(false);
 expect(state.scopes).toEqual({incidents:'own',requests:'assigned'});
 await page.reload();await page.getByRole('row').filter({hasText:'analyst'}).getByRole('button',{name:'Права доступа',exact:true}).click();await expect(p.getByLabel('Доступ к инцидентам',{exact:true})).toHaveValue('own');
 await p.screenshot({path:test.info().outputPath('record-scopes.png')});
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.getByLabel('Incident access',{exact:true})).toBeVisible();
 await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.getByLabel('Инциденттерге қол жеткізу',{exact:true})).toBeVisible();
});

test('подразделение пользователя меняется с проверкой версии',async({page})=>{
 const state=await fixture(page);await page.goto('/#/users');const row=page.getByRole('row').filter({hasText:'analyst'});
 await row.getByLabel('Подразделение: analyst',{exact:true}).selectOption('2');await expect.poll(()=>state.department).toBe(2);
 expect(state.writes[0].body).toEqual({department_id:2,expected_revision:2});await page.reload();await expect(row.getByLabel('Подразделение: analyst',{exact:true})).toHaveValue('2');
});

test('без персональных данных нет скрытого содержимого и инструментов, назначение доступно отдельно',async({page})=>{
 const state=await fixture(page,true);await page.goto('/#/incidents/1');await expect(page.locator('h1')).toHaveText('Инцидент #1');
 await expect(page.getByRole('link',{name:'Граф',exact:true})).toHaveCount(0);await expect(page.getByRole('button',{name:'PDF',exact:true})).toHaveCount(0);
 await expect(page.getByText('Архив материалов',{exact:true})).toHaveCount(0);await expect(page.getByText('Разбор жалобы моделью',{exact:true})).toHaveCount(0);
 await expect(page.locator('select[id="assign-incidents-1"]')).toBeVisible();expect(state.writes).toEqual([]);
});
