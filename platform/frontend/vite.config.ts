/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// В разработке (`npm run dev`) запросы к API уходят в ядро на 8080.
// Готовую сборку из dist раздаёт само ядро.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': 'http://127.0.0.1:8080' } },
  build: {
    outDir: 'dist', emptyOutDir: true,
    rolldownOptions: { output: { codeSplitting: { groups: [
      { name: 'charts', test: /node_modules\/(recharts|@reduxjs|react-redux|redux|reselect|immer|d3-|victory-vendor)/ },
      { name: 'locales', test: /\/src\/locales\.ts$/ },
      { name: 'qrcode', test: /node_modules\/qrcode\// },
    ] } } },
  },
  test: { environment: 'node', include: ['src/**/*.test.ts'] },
});
