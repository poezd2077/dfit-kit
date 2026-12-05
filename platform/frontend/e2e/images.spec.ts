import {test,expect,type Page} from '@playwright/test';
async function fixture(page:Page,allowed=true){
 const state={index:0,search:0,exact:0,prepared:0};
 const result={matches:[{evidence_id:2,incident_id:2,filename:'avatar-copy.jpg',title:'Повторное обращение',kind:'similar',phash_distance:3,dhash_distance:4}],more:false,coverage:{total:2,prepared:2,invalid:0}};
 await page.route('**/api/v1/**',async route=>{
  const req=route.request(),url=new URL(req.url()),path=url.pathname.replace('/api/v1','');
  if(req.method()!=='GET')expect(req.headers()['x-requested-with']).toBe('tip');
  if(path==='/incidents/1/images'&&req.method()==='POST'){expect(req.postDataJSON()).toEqual({});state.index++;state.prepared=2;return route.fulfill({status:202,json:{success:true,job_id:21}});}
  if(path==='/incidents/1/evidence/1/image-matches'){
   if(req.method()==='POST'){expect(req.postDataJSON()).toEqual({});state.search++;return route.fulfill({status:202,json:{success:true,job_id:22}});}
   state.exact++;return route.fulfill({json:{success:true,...result,matches:[{...result.matches[0],kind:'exact'}]}});
  }
  const data=path==='/me'?{user:{id:1,username:'test',role:'investigator',permissions:['incidents.view','data.personal','evidence.view','jobs.view','jobs.cancel',...(allowed?['images.compare']:[])],must_enroll_2fa:false}}
   :path==='/incidents/1'?{incident:{id:1,title:'Материал',description:'',status:'open',priority:'normal',tags:[],created_by:'test',created_at:'2026-12-03'},indicators:[],matches:[],timeline:[],network:null,threat:null}
   :path==='/incidents/1/evidence'?{items:[{id:1,incident_id:1,filename:'avatar.png',source:'Архив',source_url:null,received_date:'2026-12-03',archived_at:'2026-12-03',uploaded_by:'test',byte_size:100,sha256:'a'.repeat(64),image_mime:'image/png'}],next_before:null}
   :path==='/incidents/1/images'?{coverage:{total:2,prepared:state.prepared,invalid:0}}
   :path==='/jobs'?{jobs:state.search?[{id:22,evidence_id:1}]:[]}
   :path==='/jobs/21'?{job:{state:'succeeded',progress:{completed:2,total:2},error:null,result:{coverage:result.coverage}}}
   :path==='/jobs/22'?{job:{state:'succeeded',progress:{},error:null,result}}
   :path==='/notifications'?{items:[],unread:0}:null;
  return route.fulfill(data?{json:{success:true,...data}}:{status:403,json:{success:false,error:{code:'forbidden',message:'Нет доступа'}}});
 });return state;
}
const panel=(page:Page)=>page.locator('section.panel').filter({has:page.getByText('Архив материалов',{exact:true})});
test('точные копии и похожие аватары только по кнопке, подготовка и восстановление истории',async({page})=>{
 const state=await fixture(page);await page.goto('/#/incidents/1');const p=panel(page);await p.getByText('Открыть архив',{exact:true}).click();await expect(p.getByText('Дубликаты изображений и аватаров',{exact:true})).toBeVisible();expect(state.exact+state.search+state.index).toBe(0);
 await p.getByRole('button',{name:'Найти точные копии',exact:true}).click();await expect(p).toContainText('Точная копия файла (SHA-256)');expect(state.exact).toBe(1);
 await p.getByRole('button',{name:'Подготовить следующие 20 изображений',exact:true}).click();await expect(p).toContainText('Подготовлено 2 из 2');
 await p.getByRole('button',{name:'Найти похожие изображения',exact:true}).click();await expect(p).toContainText('pHash 3/64');await expect(p.getByRole('link',{name:'#2 · Повторное обращение'})).toBeVisible();await expect(p.locator('img')).toHaveCount(0);
 await page.reload();await panel(page).getByText('Открыть архив',{exact:true}).click();await expect(panel(page)).toContainText('pHash 3/64');expect(state.search).toBe(1);
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.getByText('Duplicate images and avatars',{exact:true})).toBeVisible();await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.getByText('Қайталанған суреттер мен аватарлар',{exact:true})).toBeVisible();await page.screenshot({path:test.info().outputPath('image-matches.png')});
});
test('право архива отдельно от права сравнения',async({page})=>{
 await fixture(page,false);await page.goto('/#/incidents/1');const p=panel(page);await p.getByText('Открыть архив',{exact:true}).click();await expect(p.getByText('#1 · avatar.png',{exact:true})).toBeVisible();await expect(p.getByRole('button',{name:'Найти точные копии',exact:true})).toHaveCount(0);await expect(p.getByText('Дубликаты изображений и аватаров',{exact:true})).toHaveCount(0);
});
