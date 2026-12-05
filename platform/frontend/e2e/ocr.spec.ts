import { test, expect, type Page } from '@playwright/test';

const png = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13]);

async function fixture(page: Page, role = 'investigator') {
  const state = { description: 'Сохранённое описание', uploads: 0, applied: [] as unknown[],
    available: true, languages: ['ru', 'kk', 'en'], conflict: false, fail: false, aiRequests: 0 };
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname.replace('/api/v1', '');
    if (path === '/incidents/1/ocr') {
      state.uploads++;
      expect(req.method()).toBe('POST');
      expect(req.postDataBuffer()).toEqual(png);
      expect(req.headers()['content-type']).toBe('image/png');
      expect(req.headers()['x-requested-with']).toBe('tip');
      expect(req.headers()['content-disposition']).toBeUndefined();
      expect(url.searchParams.get('language')).toBe('ru');
      if (state.fail) return route.fulfill({ status: 422, json: { success: false, error: { code: 'ocr_error', message: 'Файл повреждён или превышает ограничения OCR' } } });
      return route.fulfill({ json: { success: true, text: '<img src=x onerror=alert(1)> OCR 123', language: 'ru', pages: [{ page: 1, text: '<img src=x onerror=alert(1)> OCR 123' }] } });
    }
    if (path === '/incidents/1/ocr/apply') {
      state.applied.push(req.postDataJSON());
      if (state.conflict) return route.fulfill({ status: 409, json: { success: false, error: { code: 'ocr_stale', message: 'Описание изменилось. Обновите карточку' } } });
      const input = req.postDataJSON();
      state.description += '\n\n' + input.text;
      return route.fulfill({ json: { success: true } });
    }
    if (path === '/incidents/1' && req.method() === 'PATCH') {
      state.description = req.postDataJSON().description;
      return route.fulfill({ json: { success: true } });
    }
    if (path.includes('/ai/analyze')) state.aiRequests++;
    const body = path === '/me' ? { user: { id: 1, username: 'test', role, must_enroll_2fa: false } }
      : path === '/ocr/capabilities' ? { service_up: true, available: state.available, languages: state.languages }
      : path === '/incidents/1' ? { incident: { id: 1, title: 'Документ', description: state.description, status: 'open',
          tags: [], priority: 'normal', assignee: null, due_date: null, created_at: '2026-12-02', created_by: 'test' },
        indicators: [], matches: [], timeline: [], threat: null, network: null, matches_source: 'core' }
      : path === '/graph' ? { nodes: [], edges: [] } : { items: [], unread: 0, staff: [] };
    await route.fulfill({ json: { success: true, ...body } });
  });
  return state;
}

const panel = (page: Page) => page.locator('section.panel').filter({ hasText: 'Текст из файла — OCR' });
const choose = async (page: Page) => { await panel(page).getByLabel('Файл', { exact: true }).setInputFiles({ name: 'private-name.png', mimeType: 'image/png', buffer: png }); };

async function run(page: Page) {
  await panel(page).locator('summary').first().click();
  await choose(page);
  await panel(page).getByRole('button', { name: 'Распознать текст', exact: true }).click();
  await expect(panel(page).getByLabel('Распознанный текст — можно исправить')).toBeVisible();
}

test('локальная загрузка, безопасный предпросмотр, ручная правка и явное сохранение', async ({ page }) => {
  const state = await fixture(page);
  await page.goto('/#/incidents/1');
  expect(state.uploads).toBe(0);
  await run(page);
  const p = panel(page);
  await expect(p.getByLabel('Распознанный текст — можно исправить')).toHaveValue('<img src=x onerror=alert(1)> OCR 123');
  await expect(p.locator('img')).toHaveCount(0);
  expect(state.applied).toEqual([]);
  expect(state.description).toBe('Сохранённое описание');
  await p.getByLabel('Распознанный текст — можно исправить').fill('Проверенный текст 123');
  await page.setViewportSize({ width: 390, height: 844 });
  await p.getByLabel('Распознанный текст — можно исправить').scrollIntoViewIfNeeded();
  await page.screenshot({ path: test.info().outputPath('ocr-mobile-preview.png') });
  await p.getByRole('button', { name: 'Добавить в конец описания' }).click();
  await expect(p.getByRole('status')).toContainText('Текст добавлен в описание');
  expect(state.applied).toEqual([{ text: 'Проверенный текст 123', expected_description: 'Сохранённое описание' }]);
  expect(state.description).toBe('Сохранённое описание\n\nПроверенный текст 123');
  expect(state.aiRequests).toBe(0);
});

test('смена описания и конфликт на сервере не приводят к перезаписи', async ({ page }) => {
  const state = await fixture(page);
  await page.goto('/#/incidents/1');
  await run(page);
  state.conflict = true;
  const p = panel(page);
  await p.getByRole('button', { name: 'Добавить в конец описания' }).click();
  await expect(p.getByRole('alert')).toContainText('Описание изменилось');
  expect(state.description).toBe('Сохранённое описание');
  await page.getByRole('button', { name: 'Править', exact: true }).click();
  await page.locator('#ed').fill('Новое описание');
  await page.locator('#ed').locator('..').getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(p.getByRole('button', { name: 'Добавить в конец описания' })).toBeDisabled();
});

test('отсутствие языка, ошибка документа и сброс результата при перезагрузке', async ({ page }) => {
  const state = await fixture(page); state.languages = ['en'];
  await page.goto('/#/incidents/1');
  const p = panel(page);
  await p.locator('summary').first().click();
  await choose(page);
  await expect(p.getByRole('alert')).toContainText('нет языковых данных');
  await expect(p.getByRole('button', { name: 'Распознать текст', exact: true })).toBeDisabled();
  state.languages = ['ru', 'en'];
  await p.getByRole('button', { name: 'Проверить доступность' }).click();
  state.fail = true;
  await p.getByRole('button', { name: 'Распознать текст', exact: true }).click();
  await expect(p.getByRole('alert')).toContainText('Файл повреждён');
  state.fail = false;
  await p.getByRole('button', { name: 'Распознать текст', exact: true }).click();
  await expect(p.getByLabel('Распознанный текст — можно исправить')).toBeVisible();
  await page.reload();
  await p.locator('summary').first().click();
  await expect(p.getByLabel('Распознанный текст — можно исправить')).toHaveCount(0);
  expect(state.applied).toEqual([]);
});

test('обычный пользователь не видит OCR', async ({ page }) => {
  const state = await fixture(page, 'user');
  await page.goto('/#/incidents/1');
  await expect(page.locator('h1')).toHaveText('Документ');
  await expect(panel(page)).toHaveCount(0);
  expect(state.uploads).toBe(0);
});
