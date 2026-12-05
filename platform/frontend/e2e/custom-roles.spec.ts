import {test,expect,type Page} from '@playwright/test';
interface Role {id:number;name:string;base_role:string;permissions:string[];revision:number;members:number}
async function fixture(page:Page){
 const state={roles:[] as Role[],custom:null as {id:number;name:string;revision:number}|null,writes:[] as Record<string,unknown>[]};
 await page.route('**/api/v1/**',async(route)=>{
  const req=route.request(),path=new URL(req.url()).pathname.replace('/api/v1','');
  if(req.method()!=='GET'){
   const body=req.postDataJSON();expect(req.headers()['x-requested-with']).toBe('tip');state.writes.push(body);
   if(path==='/roles'){state.roles.push({...body,id:1,revision:1,members:0});return route.fulfill({status:201,json:{success:true,role_id:1}});}
   if(path.startsWith('/roles/')){
    const role=state.roles[0];
    if(body.expected_revision!==role.revision)return route.fulfill({status:409,json:{success:false,error:{code:'role_conflict',message:'Роль уже изменилась. Обновите данные'}}});
    if(req.method()==='DELETE')state.roles=[];
    else{Object.assign(role,body,{revision:role.revision+1});if(state.custom)state.custom={id:role.id,name:role.name,revision:role.revision};}
    return route.fulfill({json:{success:true}});
   }
   if(path==='/users/2'){const r=state.roles[0];state.custom={id:r.id,name:r.name,revision:r.revision};r.members=1;return route.fulfill({json:{success:true}});}
  }
  const data=path==='/me'?{user:{id:1,username:'owner',role:'admin',must_enroll_2fa:false}}
   :path==='/roles'?{roles:state.roles}
   :path==='/users'?{users:[{id:1,username:'owner',role:'admin',email:null,created_at:'2026-12-02'},{id:2,username:'analyst',role:'investigator',email:null,created_at:'2026-12-02',custom_role:state.custom,permissions_revision:1}]}
   :path==='/notifications'?{items:[],unread:0}:null;
  if(!data)return route.fulfill({status:503,json:{success:false,error:{code:'unavailable',message:'Тестовая заглушка'}}});
  return route.fulfill({json:{success:true,...data}});
 });return state;
}
const panel=(page:Page)=>page.locator('section.panel').filter({has:page.getByText('Пользовательские роли',{exact:true})});

test('создание, назначение и изменение роли с зависимыми правами',async({page})=>{
 const state=await fixture(page);await page.goto('/#/users');const p=panel(page);
 await p.getByRole('button',{name:'Создать роль',exact:true}).click();await p.getByLabel('Название роли',{exact:true}).fill('Читатель');
 await p.getByLabel('Просмотр индикаторов',{exact:true}).check();await expect(p.getByLabel('Просмотр инцидентов',{exact:true})).toBeChecked();expect(state.writes).toEqual([]);
 await p.getByRole('button',{name:'Сохранить',exact:true}).click();await expect(p.getByRole('status')).toContainText('Роль сохранена');
 expect(state.roles[0].permissions).toEqual(['incidents.view','indicators.view']);
 const row=page.getByRole('row').filter({hasText:'analyst'});await row.getByRole('combobox').selectOption('custom:1');
 await expect(p.locator('article').getByRole('button',{name:'Удалить',exact:true})).toBeDisabled();
 await page.reload();await expect(row.getByRole('combobox')).toHaveValue('custom:1');
 await p.locator('article').getByRole('button',{name:'Править',exact:true}).click();await expect(p.getByLabel('Тип доступа',{exact:true})).toBeDisabled();
 await p.getByLabel('Название роли',{exact:true}).fill('Читатель дел');await p.getByRole('button',{name:'Сохранить',exact:true}).click();
 await expect(row.getByRole('combobox').locator('option:checked')).toHaveText('Читатель дел');
});

test('конфликт версии сохраняет черновик, свободную роль можно удалить',async({page})=>{
 const state=await fixture(page);state.roles=[{id:1,name:'Читатель',base_role:'investigator',permissions:['incidents.view'],revision:1,members:0}];
 await page.goto('/#/users');const p=panel(page);await p.locator('article').getByRole('button',{name:'Править',exact:true}).click();
 await p.getByLabel('Название роли',{exact:true}).fill('Черновик');state.roles[0].revision=2;await p.getByRole('button',{name:'Сохранить',exact:true}).click();
 await expect(p.getByRole('alert')).toContainText('уже изменилась');await expect(p.getByLabel('Название роли',{exact:true})).toHaveValue('Черновик');
 await p.getByRole('button',{name:'Обновить и отменить правки'}).click();await p.locator('article').getByRole('button',{name:'Править',exact:true}).click();
 await expect(p.getByLabel('Название роли',{exact:true})).toHaveValue('Читатель');await p.screenshot({path:test.info().outputPath('custom-role-editor.png')});
 await p.getByRole('button',{name:'Отмена',exact:true}).click();await p.locator('article').getByRole('button',{name:'Удалить',exact:true}).click();
 await p.getByRole('group',{name:'Удаление роли',exact:true}).getByRole('button',{name:'Удалить',exact:true}).click();await expect(p).toContainText('Пользовательских ролей пока нет.');
});

test('публичный тип ограничен базовыми правами, редактор переведён',async({page})=>{
 await fixture(page);await page.goto('/#/users');const p=panel(page);await p.getByRole('button',{name:'Создать роль',exact:true}).click();
 await p.getByLabel('Тип доступа',{exact:true}).selectOption('user');await expect(p.getByLabel('Запуск OSINT и обогащения',{exact:true})).toHaveCount(0);await expect(p.getByLabel('Настройка прав доступа',{exact:true})).toHaveCount(0);
 await p.getByLabel('Подача заявок',{exact:true}).check();await expect(p.getByLabel('Просмотр заявок',{exact:true})).toBeChecked();
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.getByText('Custom roles',{exact:true})).toBeVisible();
 await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.getByText('Пайдаланушы рөлдері',{exact:true})).toBeVisible();
});
