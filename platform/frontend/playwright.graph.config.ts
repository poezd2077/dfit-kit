import { defineConfig } from '@playwright/test';

// Независимая проверка интерфейса с локальными заглушками API, без ядра и базы.
export default defineConfig({
  testDir: './e2e', testMatch: 'graph.spec.ts', workers: 1,
  use: {
    baseURL: 'http://127.0.0.1:18081', headless: true,
    launchOptions: process.env.TIP_E2E_CHROME ? { executablePath: process.env.TIP_E2E_CHROME } : {},
    trace: 'retain-on-failure',
  },
  webServer: {
    command: 'npm exec vite preview -- --host 127.0.0.1 --port 18081',
    url: 'http://127.0.0.1:18081', reuseExistingServer: false,
  },
});
