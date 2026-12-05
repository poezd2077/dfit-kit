import { test, expect, type Page } from '@playwright/test';

async function fixture(page: Page) {
  const state={ added:[] as {type:string;value:string}[] };
  await page.route('**/api/v1/**',async(route)=>{
    const request=route.request();const path=new URL(request.url()).pathname.replace('/api/v1','');
    if(path==='/incidents/1/indicators' && request.method()==='POST') {
      state.added.push(request.postDataJSON());
      return route.fulfill({json:{success:true}});
    }
    const body=path==='/me'?{user:{id:1,username:'test',role:'investigator',must_enroll_2fa:false}}
      :path==='/incidents/1'?{incident:{id:1,title:'Реквизиты',description:'Текст',status:'open',tags:[],priority:'normal',assignee:null,due_date:null,created_at:'2026-12-02',created_by:'test'},indicators:state.added.map((i,n)=>({...i,id:n,sha256:''})),matches:[],timeline:[],network:null,threat:null,matches_source:'core'}
      :path==='/graph'?{nodes:[],edges:[]}:{staff:[],items:[],unread:0};
    await route.fulfill({json:{success:true,...body}});
  });
  return state;
}

test('новые типы доступны в форме и показывают подписи, подсказки и цвета',async({page})=>{
  const state=await fixture(page);await page.goto('/#/incidents/1');
  const p=page.locator('section.panel').filter({has:page.locator('form.inline-form select')});
  const values=[['card','4111111111111111','Банковская карта'],['iban','KZ86125KZT5004100100','IBAN (KZ)'],
    ['bitcoin','1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa','Bitcoin'],['ethereum','0x5aeda56215b167893e80b4fe645ba6d5bab767de','Ethereum'],
    ['tron','TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL','TRON']];
  for(const [type,value,label] of values) {
    await p.locator('select').selectOption(type);
    await expect(p.getByRole('textbox')).not.toHaveAttribute('placeholder','+7 777 123 45 67');
    await expect(p).toContainText('не подтверждение владельца');
    await p.getByRole('textbox').fill(value);
    await p.getByRole('button',{name:'Добавить индикатор',exact:true}).click();
    await expect(p.locator('table').getByText(label,{exact:true})).toBeVisible();
  }
  expect(state.added.map((i)=>i.type)).toEqual(values.map(([type])=>type));
  const colors=await p.locator('table .tag').evaluateAll((tags)=>tags.map((tag)=>getComputedStyle(tag).color));
  expect(new Set(colors).size).toBe(5);
  await p.screenshot({path:test.info().outputPath('financial-types.png')});
  await page.locator('select.lang').selectOption('kk');
  await expect(p).toContainText('Банк картасы');
  await page.locator('select.lang').selectOption('en');
  await expect(p).toContainText('Bank card');
});
