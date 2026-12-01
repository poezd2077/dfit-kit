import { defineConfig } from '@playwright/test';
import { randomBytes } from 'node:crypto';
process.env.TIP_E2E_PASSWORD ??= randomBytes(24).toString('hex');
export default defineConfig({
  testDir: './e2e',
  workers: 1,
  fullyParallel: false,
  timeout: 30_000,
  use: {
    baseURL: 'http://127.0.0.1:18080',
    headless: true,
    launchOptions: process.env.TIP_E2E_CHROME ? { executablePath: process.env.TIP_E2E_CHROME } : {},
    trace: 'retain-on-failure',
  },
  webServer: {
    command: 'cargo run --offline -p tip-core --example e2e_server',
    cwd: '..',
    url: 'http://127.0.0.1:18080/api/v1/health',
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
