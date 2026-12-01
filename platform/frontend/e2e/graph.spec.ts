import { test, expect, type Page } from '@playwright/test';

// Локальные ответы API: браузерные проверки графа не отправляют данные наружу.
async function graphFixture(page: Page) {
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1', '');
    const node = { id: 'i:1', kind: 'incident', ref: 1, label: '<img src=x onerror="alert(1)">', status: 'open', network: 1 };
    const graph = { nodes: [node], edges: [], truncated: true };
    const net = { id: 1, title: 'Тестовая сеть', incidents: 1, open: 1 };
    const response = path === '/me' ? { user: { id: 1, username: 'graph-test', role: 'investigator', must_enroll_2fa: false } }
      : path === '/graph' ? graph
      : path === '/networks' ? { networks: [net] }
      : path === '/networks/1' ? { network: net, incidents: [], indicators: [], graph, source: 'core' }
      : { notifications: [], unread: 0 };
    await route.fulfill({ json: { success: true, ...response } });
  });
}

test.beforeEach(async ({ page }) => { await graphFixture(page); });

test('2D по умолчанию, ленивый 3D, безопасная подпись, клик и сохранение режима', async ({ page }) => {
  const chunks: string[] = [];
  page.on('request', (r) => { if (r.url().includes('/assets/Graph3D-')) chunks.push(r.url()); });
  await page.goto('/#/graph?min=1');
  const two = page.getByRole('button', { name: '2D', exact: true });
  const three = page.getByRole('button', { name: '3D', exact: true });
  await expect(two).toHaveAttribute('aria-pressed', 'true');
  expect(chunks).toHaveLength(0);
  await three.click();
  await expect(page.getByTestId('graph-3d').locator('canvas')).toBeVisible();
  expect(chunks.length).toBeGreaterThan(0);
  await expect(page.locator('.truncated')).toBeVisible();
  await page.reload();
  await expect(three).toHaveAttribute('aria-pressed', 'true');
  const canvas = page.getByTestId('graph-3d').locator('canvas');
  await expect(canvas).toBeVisible();
  // Единственный узел после стабилизации и zoomToFit находится в центре canvas.
  await page.waitForTimeout(5000);
  const box = (await canvas.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await expect(page.locator('.float-tooltip-kap')).toContainText('<img src=x onerror="alert(1)">');
  await expect(page.locator('.float-tooltip-kap img')).toHaveCount(0);
  await page.screenshot({ path: test.info().outputPath('graph-3d.png') });
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  await expect(page).toHaveURL(/#\/incidents\/1$/);
});

test('без WebGL возвращается в 2D и работает при недоступном localStorage', async ({ page }) => {
  await page.addInitScript(() => {
    const original = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function (type: string, ...args: unknown[]) {
      if (type.includes('webgl')) return null;
      return original.apply(this, [type, ...args] as Parameters<typeof original>);
    } as typeof original;
    Object.defineProperty(window, 'localStorage', { get() { throw new Error('Хранилище отключено'); } });
  });
  await page.goto('/#/graph?min=1');
  await page.getByRole('button', { name: '3D', exact: true }).click();
  await expect(page.locator('.graph-mode-controls').getByRole('status')).toContainText('3D недоступен');
  await expect(page.getByRole('button', { name: '2D', exact: true })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByTestId('graph-3d')).toHaveCount(0);
  await expect(page.locator('.viz canvas')).toBeVisible();
});

test('страница сети, повторные переключения и общий выбор режима', async ({ page }) => {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await page.addInitScript(() => {
    const counters = { created: 0, released: 0 };
    Object.assign(window, { graphContextCounters: counters });
    const seen = new WeakSet<object>();
    const original = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function (type: string, ...args: unknown[]) {
      const context = original.apply(this, [type, ...args] as Parameters<typeof original>);
      if (type === 'webgl2' && context && document.querySelector('.graph-3d') && !seen.has(context)) {
        seen.add(context); counters.created++;
        const ext = (context as WebGL2RenderingContext).getExtension('WEBGL_lose_context');
        if (ext) {
          const lose = ext.loseContext.bind(ext);
          ext.loseContext = () => { counters.released++; lose(); };
        }
      }
      return context;
    } as typeof original;
  });
  const contexts = () => page.evaluate(() => (window as unknown as {
    graphContextCounters: { created: number; released: number };
  }).graphContextCounters);
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('/#/networks/1');
  for (let i = 0; i < 3; i++) {
    await page.getByRole('button', { name: '3D', exact: true }).click();
    await expect(page.getByTestId('graph-3d').locator('canvas')).toHaveCount(1);
    await page.getByRole('button', { name: '2D', exact: true }).click();
    await expect(page.getByTestId('graph-3d')).toHaveCount(0);
    await expect.poll(contexts).toEqual({ created: 2 * (i + 1), released: 2 * (i + 1) });
  }
  await page.getByRole('button', { name: '3D', exact: true }).click();
  await page.getByRole('link', { name: 'весь граф →' }).click();
  await expect(page.getByRole('button', { name: '3D', exact: true })).toHaveAttribute('aria-pressed', 'true');
  expect(errors).toEqual([]);
});

test('останавливает кадры в скрытой вкладке и ограничивает плотность пикселей', async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem('tip_graph_mode', '3d');
    const frames = { requested: 0 };
    Object.assign(window, { graphFrames: frames });
    const original = window.requestAnimationFrame.bind(window);
    window.requestAnimationFrame = (callback) => { frames.requested++; return original(callback); };
  });
  await page.goto('/#/graph?min=1');
  const canvas = page.getByTestId('graph-3d').locator('canvas');
  await expect(canvas).toBeVisible();
  expect(await canvas.evaluate((el: HTMLCanvasElement) => el.width / el.clientWidth)).toBeLessThanOrEqual(2);
  const frames = () => page.evaluate(() => (window as unknown as { graphFrames: { requested: number } }).graphFrames.requested);
  await expect.poll(frames).toBeGreaterThan(5);
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  const paused = await frames();
  await page.waitForTimeout(250);
  expect(await frames()).toBe(paused);
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await expect.poll(frames).toBeGreaterThan(paused);
});
