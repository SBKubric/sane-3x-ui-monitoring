import { test } from '../fixtures/admin';
import { onboardClient } from '../fixtures/mon-client';

test('mon-client registers, is approved through the UI, and goes ONLINE', async ({ adminPage }) => {
  test.setTimeout(210_000);
  await onboardClient(adminPage);
});
