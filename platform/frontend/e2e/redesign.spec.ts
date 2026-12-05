import {test, expect, type Page} from '@playwright/test';

// Все данные синтетические, запросы перехватываются до обращения к ядру.
async function fixture(page: Page, restricted = false) {
  const incidents = Array.from({length: 64}, (_, n) => ({id: 1000 + n, title: n === 0 ? 'Поддельная инвестиционная платформа' : `Инцидент для проверки интерфейса ${n}`, status: n % 3 ? 'open' : 'closed', priority: n % 4 ? 'normal' : 'high', assignee: 'analyst', due_date: null, tags: [], merged_into: null, indicator_count: 5 + n, match_count: n % 7, created_by: 'analyst', created_at: '2026-12-04 10:30:00'}));
  await page.route('**/api/v1/**', async route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '');
    let data: object = {items: [], unread: 0};
    if (path === '/me') data = {user: {id: 1, username: 'analyst', role: restricted ? 'investigator' : 'admin', must_enroll_2fa: false, ...(restricted ? {permissions: ['incidents.view']} : {})}};
    else if (path === '/stats') data = {incidents: 101302, open: 72081, indicators: 303047, links: 18426, services: 8, services_up: 8, pending_requests: 4, by_type: [{type:'phone', count:125000},{type:'domain',count:98047},{type:'email',count:80000}], top_indicators:[{type:'domain',value:'example.invalid',incidents:12},{type:'email',value:'test@example.invalid',incidents:8}]};
    else if (path === '/incidents') data = {incidents};
    else if (path === '/services') data = {services:[{id: 'osint-service',name:'OSINT',url:'http://127.0.0.1:8105',status:'up'},{id:'llm-service',name:'LLM',url:'http://127.0.0.1:8107',status:'up'}]};
    else if (path === '/graph') data = {nodes:[],edges:[],truncated:false};
    else if (path.startsWith('/search')) data = {indicators:[],incidents:[]};
    await route.fulfill({json: {success:true,...data}});
  });
}

test('рабочая оболочка, переход к созданию и фильтрация полной таблицы', async ({page}) => {
  await fixture(page); await page.setViewportSize({width:1440,height:1000});
  await page.goto('/#/');
  await expect(page.getByRole('heading',{name:'Обзор платформы'})).toBeVisible();
  await expect(page.locator('.app-nav a.on')).toHaveText('Панель');
  await expect(page.locator('.stat')).toHaveCount(4);
  await expect(page.locator('.dashboard-page .viz .blank')).toBeVisible();
  await page.screenshot({path:test.info().outputPath('dashboard-desktop.png'),fullPage:true});
  await page.getByRole('link',{name:'+ Создать инцидент',exact:true}).click();
  await expect(page.locator('.incident-create')).toHaveAttribute('open','');
  await expect(page.locator('#case-title')).toBeVisible();
  await page.locator('.incident-create > summary').click();
  const filter = page.locator('.filters input[type=search]');
  await filter.fill('Поддельная инвестиционная');
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await expect(page.locator('tbody')).toContainText('Поддельная инвестиционная платформа');
  await filter.fill('');
  await expect(page.locator('tbody tr')).toHaveCount(50);
  await page.screenshot({path:test.info().outputPath('incidents-desktop.png'),fullPage:true});
  await page.getByRole('combobox',{name:'Язык',exact:true}).selectOption('kk');
  await expect(page.locator('.app-nav a.on')).toHaveText('Оқиғалар');
  await page.getByRole('combobox',{name:'Тіл',exact:true}).selectOption('en');
  await expect(page.locator('.app-nav a.on')).toHaveText('Incidents');
});

test('узкий экран: локальная прокрутка таблицы, переход клавиатурой и права меню',async ({page}) => {
  await fixture(page,true); await page.setViewportSize({width:390,height:844});
  await page.goto('/#/incidents');
  await expect(page.locator('tbody tr')).toHaveCount(50);
  await expect(page.locator('.app-nav a')).toHaveCount(1);
  await expect(page.locator('.app-nav')).not.toContainText('Сервисы');
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  expect(await page.locator('.scroll').evaluate(el => el.scrollWidth > el.clientWidth)).toBe(true);
  await page.screenshot({path:test.info().outputPath('incidents-mobile.png')});
  await page.keyboard.press('Tab');
  await expect(page.locator('.skip-link')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#workspace')).toBeFocused();
  await expect(page).toHaveURL(/#\/incidents$/);
});
