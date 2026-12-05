import { test, expect, type Page } from '@playwright/test';

async function fixture(page: Page, role='admin') {
  const state={revision:3,overrides:{} as Record<string,boolean>,saved:[] as unknown[],calls:[] as string[], fail:false};
  await page.route('**/api/v1/**',async(route)=>{
    const req=route.request();const path=new URL(req.url()).pathname.replace('/api/v1','');state.calls.push(req.method()+' '+path);
    if(path==='/users/2/permissions' && req.method()==='PUT') {
      expect(req.headers()['x-requested-with']).toBe('tip');
      const body=req.postDataJSON();state.saved.push(body);
      if(state.fail || body.expected_revision!==state.revision) return route.fulfill({status:409,json:{success:false,error:{code:'permissions_conflict',message:'Права или роль уже изменились. Обновите данные перед сохранением'}}});
      state.overrides=body.overrides;state.revision++;
    }
    const response=path==='/me'?{user:{id:1,username:'owner',role,email:null,must_enroll_2fa:false,...(role==='investigator'?{permissions:['incidents.view','requests.view'],permissions_revision:1}:{})}}
      :path==='/users'?{users:[{id:1,username:'owner',role:'admin',email:null,created_at:'2026-12-02'},{id:2,username:'analyst',role:'investigator',email:null,created_at:'2026-12-02'}]}
      :path==='/users/2/permissions'?{role:'investigator',revision:state.revision,overrides:state.overrides,permissions:['incidents.view']}
      :path==='/incidents'?{incidents:[]}:path==='/requests'?{requests:[]}:path==='/notifications'?{items:[],unread:0}:null;
    if(!response) return route.fulfill({status:403,json:{success:false,error:{code:'forbidden',message:'Нет доступа'}}});
    return route.fulfill({json:{success:true,...response}});
  });return state;
}
async function openEditor(page:Page) {
  await page.goto('/#/users');
  await page.getByRole('row').filter({hasText:'analyst'}).getByRole('button',{name:'Права доступа',exact:true}).click();
  return page.locator('section.panel').filter({hasText:'Права доступа: analyst'});
}

test('права по действиям сохраняются явно, сбрасываются к роли и переведены',async({page})=>{
  const state=await fixture(page);const editor=await openEditor(page);
  await editor.locator('select[id="permission-incidents.edit"]').selectOption('deny');
  expect(state.saved).toEqual([]);
  await editor.getByRole('button',{name:'Сохранить',exact:true}).click();
  await expect(editor.getByRole('status')).toContainText('Права сохранены');
  expect(state.saved[0]).toEqual({expected_revision:3,overrides:{'incidents.edit':false}});
  await editor.getByRole('button',{name:'Сбросить к правам роли'}).click();
  expect(state.overrides).toEqual({'incidents.edit':false});
  await editor.getByRole('button',{name:'Сохранить',exact:true}).click();
  await expect.poll(()=>state.overrides).toEqual({});
  await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');
  await expect(page.getByText('Permissions: analyst',{exact:true})).toBeVisible();
  await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');
  await expect(page.getByText('Қол жеткізу құқықтары: analyst',{exact:true})).toBeVisible();
});

test('конфликт версии сохраняет черновик до явного обновления',async({page})=>{
  const state=await fixture(page);const editor=await openEditor(page);
  await editor.locator('select[id="permission-requests.reject"]').selectOption('deny');
  state.revision++;
  await editor.getByRole('button',{name:'Сохранить',exact:true}).click();
  await expect(editor.getByRole('alert')).toContainText('уже изменились');
  await expect(editor.locator('select[id="permission-requests.reject"]')).toHaveValue('deny');
  await editor.getByRole('button',{name:'Обновить и отменить правки'}).click();
  await expect(editor).toContainText('Версия 4');
  await expect(editor.locator('select[id="permission-requests.reject"]')).toHaveValue('default');
  await editor.screenshot({path:test.info().outputPath('permissions-editor.png')});
});

test('следователь с правом просмотра не видит создание, инструменты и закрытые разделы',async({page})=>{
  const state=await fixture(page,'investigator');await page.goto('/#/incidents');
  await expect(page.locator('h1')).toContainText('Инциденты');
  await expect(page.getByRole('button',{name:'Создать',exact:true})).toHaveCount(0);
  await expect(page.getByRole('link',{name:'Сервисы',exact:true})).toHaveCount(0);
  await expect(page.getByRole('link',{name:'Граф',exact:true})).toHaveCount(0);
  await page.goto('/#/services');await expect(page).toHaveURL(/#\/incidents$/);
  expect(state.calls.some((p)=>p.endsWith(' /services') || p.endsWith(' /graph'))).toBe(false);
});
