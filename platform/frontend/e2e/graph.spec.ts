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
  await page.getByRole('link', { name: 'Открыть временную шкалу →' }).click();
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

test('большой граф: компактный обзор, раскрытие всех узлов и стабильный 3D', async ({ page }) => {
  const nodes: { id: string; kind: string; label: string; ref?: number; network?: number; status?: string; type?: string; degree?: number }[] = [];
  const edges: { source: string; target: string }[] = [];
  for (let i = 0; i < 1200; i++) {
    const network = Math.floor(i / 25);
    nodes.push({ id: `i:${i}`, kind: 'incident', ref: i, label: `Тест ${i}`, network, status: 'open' },
      { id: `own:${i}`, kind: 'indicator', type: 'url', label: `https://sample.test/${i}`, degree: 1 });
    edges.push({ source: `i:${i}`, target: `shared:${network}` }, { source: `i:${i}`, target: `own:${i}` });
  }
  for (let i = 0; i < 48; i++) nodes.push({ id: `shared:${i}`, kind: 'indicator', type: 'domain', label: `network-${i}.test`, degree: 25 });
  await page.route('**/api/v1/graph', (route) => route.fulfill({ json: { success: true, nodes, edges, truncated: true } }));
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto('/#/graph?min=1');
  await expect(page.locator('.graph-density')).toContainText('из 2448 узлов');
  await expect(page.locator('.graph-density')).toContainText('Представители сетей');
  const panel = (await page.locator('.graph-filters').boundingBox())!;
  const viewport = (await page.locator('.graph-mode').boundingBox())!;
  expect(panel.x + panel.width).toBeLessThan(viewport.x);
  await expect(page.locator('.viz canvas').first()).toBeVisible();
  await page.screenshot({ path: test.info().outputPath('overview-2d.png') });
  await page.getByRole('button', { name: 'Все узлы', exact: true }).click();
  await expect(page.locator('.graph-density')).toContainText('2448 из 2448');
  await page.getByRole('button', { name: 'Обзор', exact: true }).click();
  await page.getByRole('button', { name: '3D', exact: true }).click();
  await expect(page.getByTestId('graph-3d').locator('canvas')).toBeVisible();
  await page.waitForTimeout(1200);
  await page.screenshot({ path: test.info().outputPath('overview-3d.png') });
  // Видимый canvas недостаточен: проверяем, что узлы действительно занимают экран.
  const shot = await page.getByTestId('graph-3d').locator('canvas').screenshot();
  const pixelStats = await page.evaluate(async (base64) => {
    const img = new Image(); img.src = 'data:image/png;base64,' + base64; await img.decode();
    const canvas = document.createElement('canvas'); canvas.width = img.width; canvas.height = img.height;
    const ctx = canvas.getContext('2d')!; ctx.drawImage(img, 0, 0);
    const pixels = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
    let lit = 0, blue = 0, white = 0;
    for (let i = 0; i < pixels.length; i += 4) {
      const [r, g, b] = [pixels[i], pixels[i + 1], pixels[i + 2]];
      if (Math.max(r, g, b) > 95 && r + g + b > 190) lit++;
      if (b > 230 && r > 90 && r < 190 && g > 140 && g < 215) blue++;
      if (r > 190 && g > 210 && b > 235) white++;
    }
    return { lit, blue, white };
  }, shot.toString('base64'));
  expect(pixelStats.lit).toBeGreaterThan(300);
  expect(pixelStats.blue).toBeGreaterThan(20);
  expect(pixelStats.white).toBeGreaterThan(20);
  const scene = page.getByTestId('graph-3d').locator('.sigma');
  await expect(scene).toHaveAttribute('data-draw-calls', '2');
  await page.getByRole('button', { name: 'Все узлы', exact: true }).click();
  await expect(page.locator('.graph-density')).toContainText('2448 из 2448');
  await expect(scene).toHaveAttribute('data-draw-calls', '2');
  await page.waitForTimeout(700);
  const idleFrames = await scene.getAttribute('data-render-frames');
  await page.waitForTimeout(200);
  expect(await scene.getAttribute('data-render-frames')).toBe(idleFrames);
  const area = (await page.getByTestId('graph-3d').locator('canvas').boundingBox())!;
  await page.mouse.move(area.x + area.width * 0.7, area.y + area.height * 0.5);
  await page.mouse.down();
  await page.mouse.move(area.x + area.width * 0.7 + 65, area.y + area.height * 0.5 + 25, { steps: 8 });
  await page.mouse.up();
  await expect.poll(async () => Number(await scene.getAttribute('data-render-frames'))).toBeGreaterThan(Number(idleFrames));
  await expect(page).toHaveURL(/#\/graph/);
  await page.getByRole('button', { name: 'Обзор', exact: true }).click();
  await page.getByRole('button', { name: 'Скрыть фильтры', exact: true }).click();
  await expect(page.locator('.graph-filters')).toBeHidden();
  await expect.poll(async () => (await page.locator('.graph-mode').boundingBox())!.width).toBeGreaterThan(viewport.width);
  await page.getByRole('button', { name: 'Фильтры', exact: true }).click();
  await expect(page.locator('.graph-filters')).toBeVisible();
  await page.getByTestId('graph-3d').locator('canvas').evaluate((el) => el.setAttribute('data-preserved', 'yes'));
  await page.selectOption('#gf-color', 'network');
  await expect(page.getByTestId('graph-3d').locator('canvas')).toHaveAttribute('data-preserved', 'yes');
  await expect(page.getByRole('button', { name: '3D', exact: true })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByTestId('graph-3d').locator('canvas')).toBeVisible();
  expect(errors).toEqual([]);
});
