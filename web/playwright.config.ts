import { defineConfig } from '@playwright/test';
import { resolve } from 'node:path';
process.env.PLAYWRIGHT_BROWSERS_PATH ??= resolve('../.cache/playwright');
export default defineConfig({
  testDir: './e2e', workers: 1, fullyParallel: false, timeout: 60_000,
  reporter: [['list'], ['json', { outputFile: '../artifacts/verification/playwright-results.json' }]],
  outputDir: '../artifacts/verification/playwright-output',
  use: { headless: true, viewport: { width: 1440, height: 1000 }, trace: 'retain-on-failure' },
});
