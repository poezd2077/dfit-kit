import { test, expect, type Page } from '@playwright/test';

async function fixture(page: Page, role='investigator') {
  const state={detections:0,exports:[] as {regions:number[][];mode:string}[],faces:[[30,20,70,70]],fail:false};
  // Синтетическое изображение без людей: проверяются выделения, просмотр и скачивание.
  const png=await page.evaluate(async()=>{
    const canvas=document.createElement('canvas');canvas.width=200;canvas.height=140;
    const ctx=canvas.getContext('2d')!;ctx.fillStyle='#789';ctx.fillRect(0,0,200,140);
    return canvas.toDataURL('image/png').split(',')[1];
  });
  const buffer=Buffer.from(png,'base64');
  await page.route('**/api/v1/**',async(route)=>{
    const request=route.request();const path=new URL(request.url()).pathname.replace('/api/v1','');
    if(path.endsWith('/faces/detect')) {
      state.detections++;
      expect(request.postDataBuffer()).toEqual(buffer);
      return route.fulfill({json:{success:true,width:200,height:140,faces:state.faces}});
    }
    if(path.endsWith('/faces/redact')) {
      expect(request.headers()['x-requested-with']).toBe('tip');
      state.exports.push({regions:JSON.parse(request.headers()['x-face-regions']),mode:request.headers()['x-face-mode']});
      if(state.fail) return route.fulfill({status:503,json:{success:false,error:{code:'faces_error',message:'Обработка недоступна'}}});
      return route.fulfill({contentType:'image/png',body:buffer});
    }
    const body=path==='/me'?{user:{id:1,username:'test',role,must_enroll_2fa:false}}
      :path==='/ocr/capabilities'?{service_up:true,available:true,faces_available:true,languages:['ru','kk','en']}
      :path==='/incidents/1'?{incident:{id:1,title:'Изображение',description:'Текст',status:'open',tags:[],priority:'normal',assignee:null,due_date:null,created_at:'2026-12-02',created_by:'test'},indicators:[],matches:[],timeline:[],network:null,threat:null,matches_source:'core'}
      :path==='/graph'?{nodes:[],edges:[]}:{items:[],unread:0,staff:[]};
    await route.fulfill({json:{success:true,...body}});
  });
  return {state,buffer};
}
const panel=(page:Page)=>page.locator('section.panel').filter({hasText:'Скрытие лиц на изображении'});
async function detect(page:Page,buffer:Buffer){
  const p=panel(page);await p.locator('summary').first().click();
  await p.getByLabel('Файл',{exact:true}).setInputFiles({name:'private.png',mimeType:'image/png',buffer});
  await p.getByRole('button',{name:'Найти лица',exact:true}).click();
  await expect(p.getByTestId('face-regions')).toBeVisible();
}

test('обнаружение, ручное выделение, обработка, скачивание и сброс старой копии',async({page})=>{
  const {state,buffer}=await fixture(page);
  await page.goto('/#/incidents/1');
  expect(state.detections).toBe(0);
  await detect(page,buffer);
  const p=panel(page);await expect(p.getByRole('status')).toHaveText('Выделено областей: 1');
  const svg=p.getByTestId('face-regions');const box=(await svg.boundingBox())!;
  await page.mouse.move(box.x+box.width*.6,box.y+box.height*.3);
  await page.mouse.down();await page.mouse.move(box.x+box.width*.85,box.y+box.height*.8);await page.mouse.up();
  await expect(p.getByRole('status')).toHaveText('Выделено областей: 2');
  expect(state.exports).toEqual([]);
  await p.getByLabel('Способ скрытия').selectOption('mask');
  await p.getByRole('button',{name:'Обработать и показать результат'}).click();
  await expect(p.getByRole('link',{name:'Скачать PNG'})).toBeVisible();
  expect(state.exports[0].regions).toHaveLength(2);
  expect(state.exports[0].mode).toBe('mask');
  const downloadPromise=page.waitForEvent('download');
  await p.getByRole('link',{name:'Скачать PNG'}).click();
  expect((await downloadPromise).suggestedFilename()).toBe('faces-redacted.png');
  await page.screenshot({path:test.info().outputPath('faces-preview.png')});
  await p.getByLabel('Способ скрытия').selectOption('blur');
  await expect(p.getByRole('link',{name:'Скачать PNG'})).toHaveCount(0);
  await p.getByRole('button',{name:'Обработать и показать результат'}).click();
  await expect(p.getByRole('link',{name:'Скачать PNG'})).toBeVisible();
  await p.getByText('Список выделений',{exact:true}).click();
  await p.getByRole('button',{name:'Удалить область 1',exact:true}).click();
  await expect(p.getByRole('link',{name:'Скачать PNG'})).toHaveCount(0);
});

test('нулевые срабатывания не разрешают экспорт без ручного выделения; ошибка не даёт скачивание',async({page})=>{
  const {state,buffer}=await fixture(page);state.faces=[];state.fail=true;
  await page.goto('/#/incidents/1');await detect(page,buffer);
  const p=panel(page);await expect(p).toContainText('Это не означает, что лиц нет');
  await expect(p.getByRole('button',{name:'Обработать и показать результат'})).toBeDisabled();
  const box=(await p.getByTestId('face-regions').boundingBox())!;
  await page.mouse.move(box.x+10,box.y+10);await page.mouse.down();await page.mouse.move(box.x+90,box.y+80);await page.mouse.up();
  await p.getByRole('button',{name:'Обработать и показать результат'}).click();
  await expect(p.getByRole('alert')).toContainText('Обработка недоступна');
  await expect(p.getByRole('link',{name:'Скачать PNG'})).toHaveCount(0);
});

test('обычный пользователь не видит обработку лиц',async({page})=>{
  const {state}=await fixture(page,'user');await page.goto('/#/incidents/1');
  await expect(page.locator('h1')).toHaveText('Изображение');await expect(panel(page)).toHaveCount(0);
  expect(state.detections).toBe(0);
});
