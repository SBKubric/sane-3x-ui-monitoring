import { defineConfig } from '@playwright/test';

// A fresh, private Compose project. Never accept a host URL or attach traces
// containing the throwaway monitoring token.
export default defineConfig({
  testDir: '.',
  outputDir: '../test-results/live',
  workers: 1,
  retries: 0,
  forbidOnly: true,
  reporter: 'list',
  timeout: 480_000,
  use: { baseURL: 'https://mon-server:8443', ignoreHTTPSErrors: true, trace: 'off' },
});
