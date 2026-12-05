import { test, expect, type Page } from '@playwright/test';

async function fixture(page: Page, role = 'admin') {
  const state = { selected: 'test:small' as string | null, models: [{ name: 'test:small', size: 100 }], busy: false,
    jobs: [] as Record<string, unknown>[], calls: [] as { action: string; model: string }[], fail: false };
  const catalog = [{ name: 'qwen3:0.6b', download_bytes: 523000000, disk_bytes: 2119741824, memory_bytes: 2119741824, url: 'https://ollama.com/library/qwen3' }];
  await page.route('**/api/v1/**', async (route) => {
    const req = route.request(); const path = new URL(req.url()).pathname.replace('/api/v1', '');
    if (path === '/settings/ai/models' && req.method() === 'POST') {
      expect(req.headers()['x-requested-with']).toBe('tip');
      const action = req.postDataJSON(); state.calls.push(action);
      if (state.fail) return route.fulfill({ status: 503, json: { success: false, error: { code: 'runtime_unavailable', message: 'Ollama недоступен' } } });
      state.busy = true;
      state.jobs = [{ id: 'job-' + state.calls.length, ...action, state: 'running', phase: 'downloading', total: 10, completed: 2, started_at: '2026-12-02T12:00:00Z', finished_at: null, error: null }];
      return route.fulfill({ status: 202, json: { success: true, job: state.jobs[0] } });
    }
    if (path === '/settings/ai' && req.method() === 'PUT') state.selected = req.postDataJSON().model || null;
    const reply = path === '/me' ? { user: { id: 1, username: 'test', role, must_enroll_2fa: false } }
      : path === '/settings/ai/models' ? { catalog, jobs: state.jobs, busy: state.busy, disk_free_bytes: null }
      : path === '/settings/ai' ? { selected_model: state.selected, models: state.models, runtime_up: true, runtime_configured: true, service_up: true, selected_available: true, management_busy: state.busy }
      : path === '/services' ? { services: [] } : path === '/version' ? { version: 'test' } : path === '/notifications' ? { items: [], unread: 0 } : null;
    if (!reply) return route.fulfill({ status: 503, json: { success: false, error: { code: 'unavailable', message: 'Тестовая заглушка' } } });
    return route.fulfill({ json: { success: true, ...reply } });
  });
  return state;
}
const manager = (page: Page) => page.locator('section.panel').filter({ hasText: 'Модель ИИ' });

test('установка по явному действию, прогресс после перезагрузки и отдельный выбор модели', async ({ page }) => {
  const state = await fixture(page); await page.goto('/#/settings'); const panel = manager(page);
  await expect(panel).toContainText('запас диска');
  await panel.getByRole('button', { name: 'Установить', exact: true }).click();
  expect(state.calls).toEqual([]);
  await panel.getByRole('group', { name: 'Подтверждение операции' }).getByRole('button', { name: 'Начать операцию' }).click();
  await expect(panel.getByRole('progressbar')).toHaveAttribute('value', '2');
  expect(state.calls).toEqual([{ action: 'install', model: 'qwen3:0.6b' }]);
  await expect(panel.getByRole('button', { name: 'Проверить модель', exact: true }).first()).toBeDisabled();
  await page.reload(); await expect(panel.getByRole('progressbar')).toHaveAttribute('value', '2');
  state.busy = false; state.jobs[0].state = 'succeeded'; state.jobs[0].phase = 'done';
  state.models.push({ name: 'qwen3:0.6b', size: 523000000 });
  await expect(panel).toContainText('Завершено', { timeout: 15000 });
  await expect(panel.getByLabel('Модель для платформы').locator('option', { hasText: 'qwen3:0.6b' })).toHaveCount(1);
  await expect(panel).toContainText('Текущая модель: test:small');
  await panel.screenshot({ path: test.info().outputPath('model-management.png') });
});

test('удаление выбранной модели заблокировано; отмена и ошибки не меняют выбор', async ({ page }) => {
  const state = await fixture(page); await page.goto('/#/settings'); const panel = manager(page);
  await expect(panel.getByRole('button', { name: 'Удалить модель', exact: true })).toBeDisabled();
  await panel.getByRole('button', { name: 'Обновить модель', exact: true }).click();
  const confirm = panel.getByRole('group', { name: 'Подтверждение операции' });
  await expect(confirm).toContainText('содержимое этого тега');
  await confirm.getByRole('button', { name: 'Отмена', exact: true }).click();
  expect(state.calls).toEqual([]);
  state.fail = true;
  await panel.getByRole('button', { name: 'Проверить модель', exact: true }).click();
  await panel.getByRole('button', { name: 'Начать операцию' }).click();
  await expect(panel.getByRole('alert')).toContainText('Ollama недоступен');
  await expect(panel).toContainText('Текущая модель: test:small');
});

test('следователь не получает управление моделями', async ({ page }) => {
  const state = await fixture(page, 'investigator'); await page.goto('/#/settings');
  await expect(page.getByRole('heading', { name: 'Установка и обслуживание моделей' })).toHaveCount(0);
  expect(state.calls).toEqual([]);
});
