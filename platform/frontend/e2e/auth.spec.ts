import { test, expect, type Browser, type Page } from '@playwright/test';
import { createHmac, randomBytes } from 'node:crypto';
const password = process.env.TIP_E2E_PASSWORD!;
const csrf = { 'X-Requested-With': 'tip' };
async function account(page: Page) {
  const username = 'e2e-' + randomBytes(6).toString('hex');
  const r = await page.request.post('/api/v1/auth/register', { data: { username, email: username + '@e2e.test', password } });
  expect(r.status()).toBe(201);
  return username;
}
async function login(page: Page, username: string, remember = true) {
  await page.goto('/#/login');
  await page.locator('#u').fill(username);
  await page.locator('#p').fill(password);
  await page.getByRole('checkbox').setChecked(remember);
  await page.getByRole('button', { name: 'Войти', exact: true }).click();
}
async function loginOther(browser: Browser, username: string) {
  const context = await browser.newContext();
  const page = await context.newPage();
  await login(page, username);
  await expect(page.locator('.me')).toContainText(username);
  return { context, page };
}
function totp(secret: string, step: number) {
  let bits = '';
  for (const c of secret.replace(/\s/g, '')) bits += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8); counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', key).update(counter).digest();
  const offset = digest[19] & 15;
  return ((digest.readUInt32BE(offset) & 0x7fffffff) % 1000000).toString().padStart(6, '0');
}

test('запомнить меня, HttpOnly, перезагрузка, новый контекст и выход', async ({ page, context, browser }) => {
  const username = await account(page);
  await login(page, username);
  await expect(page.locator('.me')).toContainText(username);
  const cookie = (await context.cookies()).find((c) => c.name === 'tip_session')!;
  expect(cookie.httpOnly).toBe(true); expect(cookie.sameSite).toBe('Strict');
  expect(cookie.expires).toBeGreaterThan(Date.now() / 1000 + 29 * 86400);
  expect(await page.evaluate(() => document.cookie)).not.toContain('tip_session');
  await page.reload(); await expect(page.locator('.me')).toContainText(username);
  const restored = await browser.newContext({ storageState: await context.storageState() });
  const next = await restored.newPage(); await next.goto('/');
  await expect(next.locator('.me')).toContainText(username);
  await next.getByRole('button', { name: 'Выйти', exact: true }).click();
  await expect(next.locator('#u')).toBeVisible();
  expect((await next.request.get('/api/v1/me')).status()).toBe(401);
  await restored.close();
  await page.reload(); await expect(page.locator('#u')).toBeVisible();
});

test('без запоминания кука остаётся сессионной', async ({ page, context }) => {
  const username = await account(page); await login(page, username, false);
  await expect(page.locator('.me')).toContainText(username);
  expect((await context.cookies()).find((c) => c.name === 'tip_session')!.expires).toBe(-1);
  await page.reload(); await expect(page.locator('.me')).toContainText(username);
});

test('закрытие другой сессии из профиля', async ({ page, browser }) => {
  const username = await account(page); await login(page, username);
  await expect(page.locator('.me')).toContainText(username);
  const other = await loginOther(browser, username);
  await page.goto('/#/profile');
  await page.getByRole('button', { name: 'Выйти там', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Выйти там', exact: true })).toHaveCount(0);
  await other.page.reload(); await expect(other.page.locator('#u')).toBeVisible();
  await expect(page.locator('.me')).toContainText(username);
  await other.context.close();
});

test('администратор видит только профиль до включения TOTP, затем входит по одноразовому коду', async ({ page }) => {
  await login(page, 'e2e-admin');
  await expect(page.getByRole('heading', { name: 'Профиль', exact: true })).toBeVisible();
  await expect(page.locator('#top nav a')).toHaveCount(0);
  expect((await page.request.get('/api/v1/incidents')).status()).toBe(403);
  await page.goto('/#/services');
  await expect(page.getByRole('heading', { name: 'Профиль', exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Включить', exact: true }).click();
  await expect(page.locator('.qr img')).toBeVisible();
  const secret = (await page.locator('.key').innerText()).replace(/\s/g, '');
  const step = Math.floor(Date.now() / 30000);
  const used = totp(secret, step);
  await page.locator('#tf-code').fill(used);
  await page.getByRole('button', { name: 'Подтвердить', exact: true }).click();
  await expect(page.locator('#top nav a')).not.toHaveCount(0);
  await page.getByRole('button', { name: 'Выйти', exact: true }).click();
  await login(page, 'e2e-admin');
  await expect(page.locator('#c')).toBeVisible();
  await page.locator('#c').fill(used);
  await page.getByRole('button', { name: 'Войти', exact: true }).click();
  await expect(page.getByText('Неверный код из приложения', { exact: true })).toBeVisible();
  expect((await page.request.get('/api/v1/me')).status()).toBe(401);
  const fresh = totp(secret, Math.max(step + 1, Math.floor(Date.now() / 30000)));
  await page.locator('#c').fill(fresh);
  await page.getByRole('button', { name: 'Войти', exact: true }).click();
  await expect(page.locator('.me')).toContainText('e2e-admin');
  const replay = await page.request.post('/api/v1/auth/login', { headers: csrf, data: { username: 'e2e-admin', password, code: fresh } });
  expect(replay.status()).toBe(401);
});
