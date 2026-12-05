import { test, expect, type Page } from '@playwright/test';

async function fixture(page: Page) {
  const state = {
    selected_model: null as string | null, runtime_configured: true, runtime_up: true,
    models: [{ name: 'test-small:latest', size: 1024 ** 3 }, { name: 'test-large:8b', size: 8 * 1024 ** 3 }],
    failSave: false, saved: [] as string[],
  };
  await page.route('**/api/v1/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname.replace('/api/v1', '');
    if (path === '/settings/ai' && request.method() === 'PUT') {
      expect(request.headers()['x-requested-with']).toBe('tip');
      const body = request.postDataJSON();
      expect(Object.keys(body)).toEqual(['model']);
      state.saved.push(body.model);
      if (state.failSave) return route.fulfill({ status: 503, json: { success: false, error: { code: 'model_runtime_unavailable', message: 'Список моделей Ollama недоступен' } } });
      state.selected_model = body.model || null;
    }
    const response = path === '/me' ? { user: { id: 1, username: 'test-admin', role: 'admin', must_enroll_2fa: false } }
      : path === '/services' ? { services: [] }
      : path === '/version' ? { version: 'test' }
      : path === '/notifications' ? { items: [], unread: 0 }
      : path === '/settings/ai' ? { ...state, selected_available: state.runtime_up && state.models.some((m) => m.name === state.selected_model) }
      : null;
    if (!response) return route.fulfill({ status: 503, json: { success: false, error: { code: 'unavailable', message: 'Тестовая заглушка' } } });
    await route.fulfill({ json: { success: true, ...response } });
  });
  return state;
}

const panel = (page: Page) => page.locator('section.panel').filter({ hasText: 'Модель ИИ' });

test('администратор выбирает модель, сохраняет, обновляет страницу и отключает', async ({ page }) => {
  const state = await fixture(page);
  await page.goto('/#/settings');
  const p = panel(page);
  const select = p.getByLabel('Модель для платформы');
  await expect(select).toHaveValue('');
  await expect(p.getByRole('button', { name: 'Сохранить', exact: true })).toBeDisabled();
  await select.selectOption('test-large:8b');
  expect(state.saved).toEqual([]);
  await p.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(p).toContainText('Текущая модель: test-large:8b');
  await page.reload();
  await expect(select).toHaveValue('test-large:8b');
  await select.selectOption('test-small:latest');
  await p.getByRole('button', { name: 'Отмена', exact: true }).click();
  await expect(select).toHaveValue('test-large:8b');
  await select.selectOption('');
  await p.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(p).toContainText('Текущая модель: Не выбрана');
  expect(state.saved).toEqual(['test-large:8b', '']);
  await page.screenshot({ path: test.info().outputPath('ai-model-settings.png') });
});

test('пустой каталог, исчезнувшая модель, недоступный и ненастроенный Ollama', async ({ page }) => {
  const state = await fixture(page);
  state.models = [];
  state.selected_model = 'removed:latest';
  await page.goto('/#/settings');
  const p = panel(page);
  await expect(p).toContainText('нет установленных моделей');
  await expect(p).toContainText('Выбранная модель отсутствует');
  await expect(p.getByLabel('Модель для платформы')).toHaveValue('removed:latest');
  state.runtime_up = false;
  await p.locator('form').getByRole('button', { name: 'Обновить список' }).click();
  await expect(p).toContainText('Сохранённый выбор не изменён');
  await p.getByLabel('Модель для платформы').selectOption('');
  await p.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(p).toContainText('Текущая модель: Не выбрана');
  state.runtime_configured = false;
  await p.locator('form').getByRole('button', { name: 'Обновить список' }).click();
  await expect(p).toContainText('Ollama не настроен');
});

test('ошибка сохранения оставляет прежнюю модель и черновик', async ({ page }) => {
  const state = await fixture(page);
  state.selected_model = 'test-small:latest';
  state.failSave = true;
  await page.goto('/#/settings');
  const p = panel(page);
  await p.getByLabel('Модель для платформы').selectOption('test-large:8b');
  await p.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(page.locator('#toast')).toContainText('Список моделей Ollama недоступен');
  await expect(p).toContainText('Текущая модель: test-small:latest');
  await expect(p.getByLabel('Модель для платформы')).toHaveValue('test-large:8b');
  state.failSave = false;
  await p.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(p).toContainText('Текущая модель: test-large:8b');
});
