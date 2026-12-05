import {test,expect,type Page} from '@playwright/test';
async function fixture(page:Page,allowed=true,admin=false){
 const state={prepared:0,index:0,search:0,cancel:0,indexState:'',searchState:'',saved:'',revision:1};
 const job=(id:number)=>({id,state:id===21?state.indexState:state.searchState,progress:{},error:null,result:(id===21?state.indexState:state.searchState)==='succeeded'?(id===21?{prepared:3}:{matches:[{id:2,title:'Похожее обращение',excerpt:'<img src=x onerror=alert(1)>',score:.93}],approximate:false}):null});
 await page.route('**/api/v1/**',async route=>{
  const req=route.request(),url=new URL(req.url()),path=url.pathname.replace('/api/v1','');
  if(req.method()!=='GET')expect(req.headers()['x-requested-with']).toBe('tip');
  if(path==='/incidents/1/similar/index'){expect(req.postDataJSON()).toEqual({});state.index++;state.indexState='succeeded';state.prepared=3;return route.fulfill({status:202,json:{success:true,job_id:21}});}
  if(path==='/incidents/1/similar'&&req.method()==='POST'){expect(req.postDataJSON()).toEqual({min_score:.65});state.search++;state.searchState='succeeded';return route.fulfill({status:202,json:{success:true,job_id:22}});}
  if(path==='/settings/semantic'&&req.method()==='PUT'){expect(req.postDataJSON()).toEqual({model:'bge-m3:567m',expected_revision:state.revision});state.saved='bge-m3:567m';state.revision++;}
  const data=path==='/me'?{user:{id:1,username:'test',role:admin?'admin':'investigator',permissions:admin?['services.view','ai.manage','settings.view','data.personal']:['incidents.view','data.personal','jobs.view','jobs.cancel',...(allowed?['semantic.use']:[])],must_enroll_2fa:false}}
   :path==='/incidents/1'?{incident:{id:1,title:'Жалоба',description:'Сохранённое обращение',status:'open',tags:[],priority:'normal',created_at:'2026-12-03',created_by:'test'},indicators:[],matches:[],timeline:[],network:null,threat:null}
   :path==='/incidents/1/similar'?{configured:true,eligible:true,model:'bge-m3:567m',coverage:{prepared:state.prepared,total:3}}
   :path==='/jobs'?{jobs:url.searchParams.get('kind')==='semantic_index'?(state.index?[{id:21}]:[]):(state.search?[{id:22}]:[])}
   :path==='/jobs/21'?{job:job(21)}:path==='/jobs/22'?{job:job(22)}
   :path==='/settings/semantic'?{settings:{revision:state.revision,model:state.saved,digest:state.saved?'a'.repeat(64):''},models:[{name:'bge-m3:567m'}],runtime_up:true}
   :path==='/settings/ai'?{selected_model:null,embedding_model:state.saved,models:[],runtime_up:true,runtime_configured:true,selected_available:false}
   :path==='/settings/ai/models'?{catalog:[],jobs:[],busy:false,disk_free_bytes:null}
   :path==='/services'?{services:[]}:path==='/version'?{version:'test'}:path==='/notifications'?{items:[],unread:0}:path==='/graph'?{nodes:[],edges:[]}:null;
  return route.fulfill(data?{json:{success:true,...data}}:{status:403,json:{success:false,error:{code:'forbidden',message:'Нет доступа'}}});
 });return state;
}
const panel=(page:Page)=>page.locator('section.panel').filter({has:page.getByText('Похожие жалобы по смыслу',{exact:true})});
test('подготовка и поиск по кнопке, безопасная выдача, сохранение результата и три языка',async({page})=>{
 const state=await fixture(page);await page.goto('/#/incidents/1');const p=panel(page);await expect(p).toBeVisible();expect(state.index+state.search).toBe(0);
 await p.getByRole('button',{name:'Подготовить следующие 100',exact:true}).click();await expect(p).toContainText('Подготовлено за этот запуск: 3');await expect(p).toContainText('Подготовлено 3 из 3');
 await p.getByRole('button',{name:'Найти похожие',exact:true}).click();await expect(p.getByRole('link',{name:'#2 · Похожее обращение'})).toBeVisible();await expect(p).toContainText('Сходство: 0.930');await expect(p.locator('img')).toHaveCount(0);await expect(p).toContainText('<img src=x onerror=alert(1)>');expect(state.index).toBe(1);expect(state.search).toBe(1);
 await page.reload();await expect(panel(page).getByRole('link',{name:'#2 · Похожее обращение'})).toBeVisible();expect(state.index+state.search).toBe(2);
 await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('en');await expect(page.getByText('Semantically similar complaints',{exact:true})).toBeVisible();await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('kk');await expect(page.getByText('Мағынасы ұқсас шағымдар',{exact:true})).toBeVisible();await page.screenshot({path:test.info().outputPath('semantic-search.png')});
});
test('без права поиска инструмент скрыт',async({page})=>{
 await fixture(page,false);await page.goto('/#/incidents/1');await expect(page.locator('h1')).toHaveText('Жалоба');await expect(panel(page)).toHaveCount(0);
});
test('администратор выбирает отдельную модель с версией настроек',async({page})=>{
 const state=await fixture(page,true,true);await page.goto('/#/settings');const p=page.locator('section.panel').filter({has:page.getByText('Модель смыслового поиска',{exact:true})});await p.getByLabel('Модель для сравнения жалоб',{exact:true}).selectOption('bge-m3:567m');expect(state.saved).toBe('');await p.getByRole('button',{name:'Сохранить',exact:true}).click();await expect.poll(()=>state.saved).toBe('bge-m3:567m');await page.reload();await expect(p.getByLabel('Модель для сравнения жалоб',{exact:true})).toHaveValue('bge-m3:567m');
});
