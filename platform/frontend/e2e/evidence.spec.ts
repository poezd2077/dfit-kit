import { test, expect, type Page } from '@playwright/test';

const bytes=Buffer.from('original bytes\n');
async function fixture(page:Page,role='investigator') {
  const state={items:[] as Record<string,unknown>[],uploads:0,corrupt:false,more:false};
  await page.route('**/api/v1/**',async(route)=>{
    const req=route.request();const url=new URL(req.url());const path=url.pathname.replace('/api/v1','');
    if(path.endsWith('/evidence/upload')) {
      const meta=JSON.parse(Buffer.from(req.headers()['x-evidence-metadata'],'base64').toString('utf8'));
      expect(req.postDataBuffer()).toEqual(bytes);expect(req.headers()['x-requested-with']).toBe('tip');
      state.uploads++;
      state.items=[{...meta,id:1,incident_id:1,archived_at:'2026-12-02 12:00:00',uploaded_by:'test',byte_size:bytes.length,sha256:'a'.repeat(64)}];
      return route.fulfill({status:201,json:{success:true,evidence_id:1,sha256:'a'.repeat(64)}});
    }
    if(path.endsWith('/evidence/1/verify')) {
      if(state.corrupt) return route.fulfill({status:409,json:{success:false,error:{code:'evidence_corrupt',message:'SHA-256 материала не совпадает. Скачивание оригинала остановлено'}}});
      return route.fulfill({json:{success:true,intact:true}});
    }
    if(path.endsWith('/evidence/1/download')) return route.fulfill({contentType:'application/octet-stream',body:bytes});
    if(path.endsWith('/evidence/1/manifest.json')) return route.fulfill({contentType:'application/json',body:JSON.stringify({schema:'tip-evidence-v1',evidence:state.items[0]})});
    const body=path==='/me'?{user:{id:1,username:'test',role,must_enroll_2fa:false}}
      :path.endsWith('/evidence')?{items:url.searchParams.has('before')?[]:state.items,next_before:state.more&&!url.searchParams.has('before')?1:null}
      :path==='/incidents/1'?{incident:{id:1,title:'Материалы',description:'Текст',status:'open',tags:[],priority:'normal',assignee:null,due_date:null,created_at:'2026-12-02',created_by:'test'},indicators:[],matches:[],timeline:[],network:null,threat:null,matches_source:'core'}
      :path==='/graph'?{nodes:[],edges:[]}:{staff:[],items:[],unread:0};
    await route.fulfill({json:{success:true,...body}});
  });return state;
}
const panel=(page:Page)=>page.locator('section.panel').filter({hasText:'Архив материалов'});

test('архив сохраняется только по кнопке: оригинал, источник, дата, проверка и скачивание',async({page})=>{
  const state=await fixture(page);await page.goto('/#/incidents/1');const p=panel(page);
  await p.locator('summary').first().click();
  await p.getByLabel('Файл',{exact:true}).setInputFiles({name:'чек.bin',mimeType:'application/octet-stream',buffer:bytes});
  await p.getByLabel('Откуда получен материал').fill('Передано заявителем');
  await p.getByLabel('Ссылка на источник (необязательно)',{exact:true}).fill('https://example.test/source');
  await p.getByLabel('Дата получения',{exact:true}).fill('2026-12-01');
  expect(state.uploads).toBe(0);
  await p.getByRole('button',{name:'Сохранить оригинал в архив'}).click();
  await expect(p).toContainText('Материал сохранён.');await expect(p).toContainText('чек.bin');
  expect(state.items[0].received_date).toBe('2026-12-01');
  await p.getByRole('button',{name:'Проверить SHA-256'}).click();
  await expect(p).toContainText('SHA-256 совпал при проверке.');
  const original=page.waitForEvent('download');await p.getByRole('button',{name:'Скачать оригинал'}).click();
  expect((await original).suggestedFilename()).toBe('чек.bin');
  const manifest=page.waitForEvent('download');await p.getByRole('button',{name:'Метаданные JSON'}).click();
  expect((await manifest).suggestedFilename()).toBe('evidence-1.json');
  await p.screenshot({path:test.info().outputPath('evidence-archive.png')});
  await page.reload();await p.locator('summary').first().click();await expect(p).toContainText('чек.bin');
});

test('ошибка целостности отображается, отметка успешной проверки очищается',async({page})=>{
  const state=await fixture(page);state.items=[{id:1,incident_id:1,filename:'test.bin',source:'Тест',source_url:null,received_date:'2026-12-01',archived_at:'2026-12-02 12:00:00',uploaded_by:'test',byte_size:10,sha256:'a'.repeat(64)}];
  await page.goto('/#/incidents/1');const p=panel(page);await p.locator('summary').first().click();
  await p.getByRole('button',{name:'Проверить SHA-256'}).click();await expect(p).toContainText('SHA-256 совпал при проверке.');
  state.corrupt=true;await p.getByRole('button',{name:'Проверить SHA-256'}).click();
  await expect(p.getByRole('alert')).toContainText('SHA-256 материала не совпадает');
  await expect(p.getByText('SHA-256 совпал при проверке.',{exact:true})).toHaveCount(0);
});

test('обычный пользователь не видит архив',async({page})=>{
  await fixture(page,'user');await page.goto('/#/incidents/1');await expect(page.locator('h1')).toHaveText('Материалы');
  await expect(panel(page)).toHaveCount(0);
});
