import { test, expect, type Page } from '@playwright/test';

async function fixture(page: Page, role = 'investigator') {
  const state = {
    title: 'Жалоба', description: 'Заявитель сообщает: звонок с +77771234567, просили код из СМС.',
    indicators: [] as { id: number; type: string; value: string; sha256: string }[],
    analyses: 0, added: [] as unknown[], fail: false,
  };
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname.replace('/api/v1', '');
    if (path.endsWith('/ai/analyze')) {
      state.analyses++;
      expect(req.method()).toBe('POST');
      expect(req.postDataJSON()).toEqual({ language: 'ru', max_words: 300 });
      if (state.fail) return route.fulfill({ status: 503, json: { success: false, error: { code: 'ai_unavailable', message: 'Модель недоступна или занята. Повторите позже' } } });
      return route.fulfill({ json: { success: true, model: 'test:small', sources: [
        { id: 'S1', field: 'title', text: state.title }, { id: 'S2', field: 'description', text: state.description },
      ], result: {
        facts: [{ text: '<img src=x onerror=alert(1)>', source: 'S2', quote: 'звонок с +77771234567' }],
        hypotheses: [{ text: 'Выманивание кода', source: 'S2', quote: 'просили код из СМС', check: 'Проверить переписку' }],
        techniques: [{ text: 'Социальная инженерия', source: 'S2', quote: 'просили код из СМС' }],
        indicators: [{ type: 'phone', value: '+77771234567', source: 'S2', quote: 'звонок с +77771234567' }],
        limitations: ['Сообщение заявителя не является доказательством'],
      } } });
    }
    if (path === '/incidents/1/indicators' && req.method() === 'POST') {
      state.added.push(req.postDataJSON());
      state.indicators.push({ id: 1, sha256: '', ...req.postDataJSON() });
      return route.fulfill({ json: { success: true } });
    }
    if (path === '/incidents/1' && req.method() === 'PATCH') {
      Object.assign(state, req.postDataJSON());
      return route.fulfill({ json: { success: true } });
    }
    const response = path === '/me' ? { user: { id: 1, username: 'test', role, must_enroll_2fa: false } }
      : path === '/incidents/1' ? { incident: { id: 1, title: state.title, description: state.description, status: 'open',
          tags: [], priority: 'normal', assignee: null, due_date: null, created_at: '2026-12-02', created_by: 'test' },
        indicators: state.indicators, matches: [], timeline: [], network: null, threat: null, matches_source: 'core' }
      : path === '/graph' ? { nodes: [], edges: [] } : { items: [], unread: 0, staff: [] };
    await route.fulfill({ json: { success: true, ...response } });
  });
  return state;
}

const panel = (page: Page) => page.locator('section.panel').filter({ hasText: 'Разбор жалобы моделью' });

test('разбор запускается только по кнопке; цитаты, безопасный текст и добавление после проверки', async ({ page }) => {
  const state = await fixture(page);
  await page.goto('/#/incidents/1');
  const p = panel(page);
  await p.locator('summary').first().click();
  expect(state.analyses).toBe(0);
  await p.getByRole('button', { name: 'Передать жалобу модели' }).click();
  await expect(p).toContainText('<img src=x onerror=alert(1)>');
  await expect(p.locator('img')).toHaveCount(0);
  await expect(p).toContainText('Проверить переписку');
  await expect(p).toContainText('[S2] «звонок с +77771234567»');
  expect(state.added).toEqual([]);
  await p.getByRole('button', { name: 'Добавить индикатор', exact: true }).click();
  await expect(p.getByRole('button', { name: 'Уже в инциденте' })).toBeDisabled();
  expect(state.added).toEqual([{ type: 'phone', value: '+77771234567' }]);
  await p.getByRole('heading', { name: 'Источники', exact: true }).scrollIntoViewIfNeeded();
  await page.screenshot({ path: test.info().outputPath('analysis-review.png') });
  await page.reload();
  await expect(p.getByRole('heading', { name: 'Источники', exact: true })).toHaveCount(0);
  expect(state.analyses).toBe(1);
});

test('при изменении описания прежние предложения нельзя применить', async ({ page }) => {
  await fixture(page);
  await page.goto('/#/incidents/1');
  const p = panel(page);
  await p.locator('summary').first().click();
  await p.getByRole('button', { name: 'Передать жалобу модели' }).click();
  await expect(p.getByRole('button', { name: 'Добавить индикатор', exact: true })).toBeEnabled();
  await page.getByRole('button', { name: 'Править', exact: true }).click();
  await page.locator('#ed').fill('Изменённое описание');
  await page.locator('#ed').locator('..').getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(p.getByRole('alert')).toContainText('Название или описание изменилось');
  await expect(p.getByRole('button', { name: 'Добавить индикатор', exact: true })).toBeDisabled();
});

test('ошибка модели показана без предложений и изменений', async ({ page }) => {
  const state = await fixture(page); state.fail = true;
  await page.goto('/#/incidents/1');
  const p = panel(page);
  await p.locator('summary').first().click();
  await p.getByRole('button', { name: 'Передать жалобу модели' }).click();
  await expect(p.getByRole('alert')).toContainText('Модель недоступна');
  await expect(p.getByRole('button', { name: 'Добавить индикатор', exact: true })).toHaveCount(0);
  expect(state.added).toEqual([]);
});

test('обычный пользователь не видит разбор', async ({ page }) => {
  const state = await fixture(page, 'user');
  await page.goto('/#/incidents/1');
  await expect(page.locator('h1')).toHaveText('Жалоба');
  await expect(panel(page)).toHaveCount(0);
  expect(state.analyses).toBe(0);
});
