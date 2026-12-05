import { test, expect, type Page } from '@playwright/test';

async function fixture(page: Page, role = 'investigator', mustEnroll = false) {
  const requests: string[] = [];
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('request', (request) => {
    if (request.method() !== 'GET' || new URL(request.url()).origin !== 'http://127.0.0.1:18081') requests.push(request.url());
  });
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'clipboard', { configurable: true, value: {
      writeText: async (text: string) => { Object.assign(window, { copiedInstruction: text }); },
    } });
  });
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '');
    const id = Number(path.split('/').at(-1));
    const graph = { nodes: [], edges: [] };
    const response = path === '/me' ? { user: { id: 1, username: 'template-test', role, must_enroll_2fa: mustEnroll } }
      : path.startsWith('/incidents/') ? {
        incident: { id, title: 'Тестовая карточка', description: 'Тестовое описание, которое нельзя копировать автоматически',
          status: 'open', created_at: '2026-12-02', created_by: 'test', tags: [], priority: 'normal', assignee: null, due_date: null },
        indicators: [], matches: [], timeline: [], threat: null, network: null, matches_source: 'core',
      }
      : path.startsWith('/networks/') ? {
        network: { id, title: 'Тестовая сеть', incidents: 0, open: 0 }, incidents: [], indicators: [], graph, source: 'core', summary: null,
      }
      : path === '/graph' ? graph : { staff: [], items: [], unread: 0, sessions: [] };
    await route.fulfill({ json: { success: true, ...response } });
  });
  return { requests, errors };
}

const panel = (page: Page) => page.locator('section.panel').filter({ hasText: 'Поручения для ИИ' });

test('поручение: выбор не стирает правки, применение, копирование, сброс при переходе', async ({ page }) => {
  const { requests, errors } = await fixture(page);
  await page.goto('/#/incidents/1');
  const p = panel(page);
  await expect(p).toContainText('черновик поручения');
  await p.locator('summary').click();
  const draft = p.getByLabel('Текст поручения');
  await expect(draft).toHaveValue(/Контекст: инцидент № 1/);
  await expect(draft).not.toHaveValue(/Тестовое описание/);
  await draft.fill('Моя правка');
  await p.getByLabel('Шаблон', { exact: true }).selectOption('links');
  await expect(draft).toHaveValue('Моя правка');
  await p.getByRole('button', { name: 'Заменить текст шаблоном' }).click();
  await expect(draft).toHaveValue(/Объясни связи/);
  await expect(draft).toHaveValue(/не доказывает/);
  const text = await draft.inputValue();
  await p.getByRole('button', { name: 'Скопировать поручение' }).click();
  await expect(p.getByRole('status')).toHaveText('Поручение скопировано.');
  expect(await page.evaluate(() => (window as unknown as { copiedInstruction: string }).copiedInstruction)).toBe(text);
  await draft.fill('');
  await expect(p.getByRole('button', { name: 'Скопировать поручение' })).toBeDisabled();
  await draft.fill('Несохранённый черновик');
  await page.evaluate(() => { location.hash = '/incidents/2'; });
  await expect(page.locator('h1')).toHaveText('Тестовая карточка');
  await p.locator('summary').click();
  await expect(draft).toHaveValue(/Контекст: инцидент № 2/);
  await expect(draft).not.toHaveValue(/Несохранённый черновик/);
  await page.reload();
  await p.locator('summary').click();
  await expect(draft).toHaveValue(/Разбери предоставленный текст/);
  expect(requests).toEqual([]);
  expect(errors).toEqual([]);
});

test('сеть: только подходящие шаблоны и ошибка буфера обмена', async ({ page }) => {
  const { requests, errors } = await fixture(page, 'admin');
  await page.goto('/#/networks/7');
  const p = panel(page);
  await p.locator('summary').click();
  await expect(p.getByLabel('Шаблон', { exact: true }).getByRole('option')).toHaveCount(2);
  await expect(p.getByLabel('Текст поручения')).toHaveValue(/Контекст: сеть № 7/);
  await p.getByLabel('Шаблон', { exact: true }).selectOption('summary');
  await p.getByRole('button', { name: 'Заменить текст шаблоном' }).click();
  await expect(p.getByLabel('Текст поручения')).toHaveValue(/Подготовь краткую сводку/);
  await page.evaluate(() => { navigator.clipboard.writeText = async () => { throw new Error('Нет доступа'); }; });
  await p.getByRole('button', { name: 'Скопировать поручение' }).click();
  await expect(p.getByRole('status')).toContainText('Выделите текст');
  await page.setViewportSize({ width: 390, height: 844 });
  await p.scrollIntoViewIfNeeded();
  expect(await p.evaluate((element) => element.scrollWidth <= element.clientWidth && element.getBoundingClientRect().width <= window.innerWidth)).toBe(true);
  await page.screenshot({ path: test.info().outputPath('templates-mobile.png') });
  expect(requests).toEqual([]);
  expect(errors).toEqual([]);
});

for (const language of ['en', 'kk']) {
  test(`язык ${language}: все шаблоны переводятся, смена языка сохраняет правки`, async ({ page }) => {
    await fixture(page);
    await page.goto('/#/incidents/1');
    const p = panel(page);
    await p.locator('summary').click();
    const draft = page.locator('details textarea');
    await draft.fill('Сохранить правку');
    await page.locator('select.lang').selectOption(language);
    await expect(draft).toHaveValue('Сохранить правку');
    const translatedPanel = page.locator('section.panel').filter({ has: page.locator('select[id$="-template"]') });
    for (const value of ['complaint', 'links', 'summary']) {
      await translatedPanel.locator('select').first().selectOption(value);
      await translatedPanel.getByRole('button').first().click();
      const text = await draft.inputValue();
      expect(text).not.toMatch(/aiTemplates\.|{{|Сохранить правку|Разбери|Объясни|Подготовь/);
      expect(text).toContain('1');
    }
    await page.screenshot({ path: test.info().outputPath(`templates-${language}.png`) });
  });
}

test('обычный пользователь не видит поручения', async ({ page }) => {
  await fixture(page, 'user');
  await page.goto('/#/incidents/1');
  await expect(page.locator('h1')).toHaveText('Тестовая карточка');
  await expect(panel(page)).toHaveCount(0);
});

test('обязательная 2FA оставляет доступ только к профилю', async ({ page }) => {
  await fixture(page, 'investigator', true);
  await page.goto('/#/incidents/1');
  await expect(page.locator('#pw-cur')).toBeVisible();
  await expect(panel(page)).toHaveCount(0);
});


test('язык ответа и лимит: применение, проверка границ и копирование', async ({ page }) => {
  const { requests, errors } = await fixture(page);
  await page.goto('/#/incidents/1');
  const p = panel(page);
  await p.locator('summary').click();
  const draft = p.getByLabel('Текст поручения');
  const language = p.getByLabel('Язык ответа');
  const limit = p.getByLabel('Максимум слов в ответе');
  const apply = p.getByRole('button', { name: 'Заменить текст шаблоном' });
  await expect(language).toHaveValue('ru');
  await expect(limit).toHaveValue('300');
  await expect(draft).toHaveValue(/языке: русский.*не более 300 слов/s);
  await draft.fill('Свой текст');
  await language.selectOption('kk');
  await limit.fill('500');
  await expect(draft).toHaveValue('Свой текст');
  await apply.click();
  await expect(draft).toHaveValue(/языке: казахский.*не более 500 слов/s);
  for (const invalid of ['', '0', '-1', '49', '2001', '150.5']) {
    await limit.fill(invalid);
    await expect(limit).toHaveAttribute('aria-invalid', 'true');
    await expect(p.getByRole('alert')).toContainText('Введите целое число');
    await expect(apply).toBeDisabled();
    await expect(draft).toHaveValue(/не более 500 слов/);
  }
  for (const valid of ['50', '2000']) {
    await limit.fill(valid);
    await expect(limit).toHaveAttribute('aria-invalid', 'false');
    await expect(p.getByRole('alert')).toHaveCount(0);
    await apply.click();
    await expect(draft).toHaveValue(new RegExp(`не более ${valid} слов`));
  }
  await language.selectOption('en');
  await apply.click();
  await expect(draft).toHaveValue(/языке: английский.*не более 2000 слов/s);
  await p.getByRole('button', { name: 'Скопировать поручение' }).click();
  await expect(p.getByRole('status')).toHaveText('Поручение скопировано.');
  const copied = await page.evaluate(() => (window as unknown as { copiedInstruction: string }).copiedInstruction);
  expect(copied).toBe(await draft.inputValue());
  expect(copied).toContain('не более 2000 слов');
  await page.evaluate(() => { location.hash = '/incidents/2'; });
  await p.locator('summary').click();
  await expect(language).toHaveValue('ru');
  await expect(limit).toHaveValue('300');
  await expect(draft).toHaveValue(/Контекст: инцидент № 2/);
  expect(requests).toEqual([]);
  expect(errors).toEqual([]);
});

for (const language of ['en', 'kk']) {
  test(`язык ответа по умолчанию ${language}, все варианты в поручении`, async ({ page }) => {
    const { requests, errors } = await fixture(page);
    await page.addInitScript((code) => localStorage.setItem('tip_lang', code), language);
    await page.goto('/#/networks/1');
    const p = page.locator('section.panel').filter({ has: page.locator('select[id$="-template"]') });
    await p.locator('summary').click();
    const selects = p.locator('select');
    const responseLanguage = selects.nth(1);
    await expect(responseLanguage).toHaveValue(language);
    await expect(p.locator('input[type=number]')).toHaveValue('300');
    const names = language === 'en' ? ['Russian', 'Kazakh', 'English'] : ['орыс', 'қазақ', 'ағылшын'];
    for (const [index, code] of ['ru', 'kk', 'en'].entries()) {
      await responseLanguage.selectOption(code);
      await p.getByRole('button').first().click();
      const text = await p.locator('textarea').inputValue();
      expect(text).toContain(names[index]);
      expect(text).toContain('300');
      expect(text).not.toMatch(/aiTemplates\.|{{/);
    }
    expect(requests).toEqual([]);
    expect(errors).toEqual([]);
  });
}
