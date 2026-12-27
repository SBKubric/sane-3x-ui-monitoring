import { lookup } from 'node:dns/promises';
import { readFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import type { APIRequestContext, APIResponse } from '@playwright/test';
import { E2E_PASSWORD, E2E_USERNAME, expect, test } from '../fixtures/admin';
import { CLIENT_NAME, onboardClient } from '../fixtures/mon-client';
import { checkContract, currentTransition, type Key, type Target, type Transition } from './checks';
import { approveAfterProbe, panelPort as port, readinessConfig, tunnelHealth } from './readiness';

const panelUrl = 'https://panel:2053';
const xhr = { 'X-Requested-With': 'XMLHttpRequest' };
const settingsPath = '/admin/api/settings';
const clientsPath = '/admin/api/clients';
const monitoring = '/panel/api/monitoring';

// Refuse a bare host-side Playwright invocation before login or DNS lookup.
test.beforeAll(() => {
  if (process.env.NODE_EXTRA_CA_CERTS !== '/run/m95/panel.pem') {
    throw new Error('run only in the isolated Compose project via sh e2e/live/run.sh');
  }
  readFileSync('/run/m95/panel.pem');
});

// Both APIs use this envelope, including for errors returned with HTTP 200.
// Never dump a settings response: it includes the monitoring token.
async function obj(response: APIResponse) {
  const { success, msg, obj } = await response.json();
  if (!response.ok() || !success) {
    throw new Error(`${new URL(response.url()).pathname}: HTTP ${response.status()} ${msg}`);
  }
  return obj;
}

async function addInbound(panel: APIRequestContext, serverIP: string): Promise<number> {
  // The default Xray template blocks geoip:private. Permit ONLY the tunnel
  // probe destination ahead of that rule, never the whole Compose subnet.
  const config = await obj(await panel.get('/panel/xray/getDefaultJsonConfig'));
  config.routing.rules.unshift({
    type: 'field', ip: [`${serverIP}/32`], port: '8443', network: 'tcp', outboundTag: 'direct',
  });
  await obj(await panel.post('/panel/xray/update', { form: { xraySetting: JSON.stringify(config) } }));
  const inbound = await obj(await panel.post('/panel/api/inbounds/add', {
    data: {
      remark: 'M95 direct', enable: true, listen: '', port, protocol: 'vless',
      settings: JSON.stringify({ clients: [], decryption: 'none', encryption: 'none', fallbacks: [] }),
      streamSettings: JSON.stringify({ network: 'tcp', security: 'none', tcpSettings: { header: { type: 'none' } } }),
      sniffing: JSON.stringify({ enabled: false, destOverride: [] }),
    },
  }));
  expect(inbound.id).toBeGreaterThan(0);
  await xray(panel, 'restart');
  return inbound.id;
}

// Disabling the database row means PAUSED, not DOWN. Stop just this disposable
// panel's Xray (one inbound), keeping /mon/v1, the registry and heartbeat up.
async function xray(panel: APIRequestContext, action: 'stop' | 'restart') {
  await obj(await panel.post(`/panel/api/server/${action}XrayService`));
  await expect.poll(() => new Promise<string>(resolve => {
    const socket = createConnection({ host: 'panel', port, timeout: 1500 });
    socket.once('connect', () => { socket.destroy(); resolve('listening'); });
    socket.once('timeout', () => { socket.destroy(); resolve('timeout'); });
    socket.once('error', error => resolve((error as NodeJS.ErrnoException).code || 'error'));
  }), { timeout: 15_000 }).toBe(action === 'stop' ? 'ECONNREFUSED' : 'listening');
}

async function configure(admin: APIRequestContext, panel: APIRequestContext) {
  const monToken = readFileSync('/run/m95/token', 'utf8').trim();
  const panelCa = readFileSync('/run/m95/panel.pem', 'utf8');
  const connection = { panelUrl, monToken, panelCa, realHost: 'panel' };
  const state = await panel.get('/mon/v1/state', {
    headers: { Authorization: `Bearer ${monToken}` }, maxRedirects: 0,
  }).catch(() => { throw new Error('panel /mon/v1/state transport error'); });
  expect(state.status(), 'panel CLI monitoring enable/token or contract path').toBe(200);
  checkContract(state.headers()['x-mon-contract'], (await state.json()).contract);

  const { bootstrap, settings } = await obj(await admin.get(settingsPath));
  const { address } = await lookup('mon-server', { family: 4 });
  expect(bootstrap.publicIp).toBe(address);
  const inboundId = await addInbound(panel, address);
  // Exercise mon-server's own TLS and contract checks before waiting for a poll.
  const check = () => admin.post(`${settingsPath}/check`, { headers: xhr, data: connection });
  const checked = await obj(await check());
  expect(checked.inbounds).toBe(1);
  expect(checked.override.enabled).toBe(false);
  await obj(await admin.post(settingsPath, {
    headers: xhr,
    data: { ...settings, ...connection, intervalMs: 5000, budgetMs: 4000, startJitterMs: 500 },
  }));
  // Settings Save does not ensure the probe account. Wait for the real
  // minute poll to do it before the box fetches its initial config.
  await expect.poll(async () => (await obj(await admin.get(settingsPath))).panel,
    { timeout: 95_000, intervals: [3000] }).toMatchObject({
    configured: true, reachable: true, polled: true, contractError: '', inbounds: 1,
  });
  const ready = await obj(await check());
  expect(ready.probeError).toBe('');
  expect(ready.probeItems.direct).toBe(1);
  // The account may still be pending in Xray. Reload the persisted account
  // after ensure and prove that it can actually carry TLS before approval.
  const material = await panel.get('/mon/v1/probe/configs', {
    params: { host: 'panel' }, headers: { Authorization: `Bearer ${monToken}` }, maxRedirects: 0,
  }).catch(() => { throw new Error('panel /mon/v1/probe/configs transport error'); });
  expect(material.status()).toBe(200);
  const config = readinessConfig(await material.json(), inboundId, address);
  await xray(panel, 'restart');
  return { inboundId, config };
}

async function transition(
  admin: APIRequestContext, panel: APIRequestContext, key: Key, from: string, to: string, after: number,
) {
  await test.step(`heartbeat → direct ${from} → ${to}`, async () => {
    await expect(async () => {
      const { clients } = await obj(await admin.get(clientsPath));
      const box = clients.find((c: { id: string }) => c.id === key.monClientId);
      expect(box.state).toBe('ONLINE');
      expect(box.lastHeartbeat).toBeGreaterThan(after);
      expect(box.serverRevision).toBeTruthy();
      expect(box.appliedRevision).toBe(box.serverRevision);
      expect(box.rejectedTargets).toEqual([]);
      const { inbounds } = await obj(await panel.get(`${monitoring}/targets`));
      const targets: Target[] = inbounds.flatMap((i: { targets: Target[] }) => i.targets);
      const events: Transition[] = await obj(await panel.get(`${monitoring}/events`, {
        params: { inboundKind: key.inboundKind, inboundId: key.inboundId },
      }));
      const event = currentTransition(key, targets, events, from, to, after);
      expect(event, `direct ${from} → ${to}; targets: ${JSON.stringify(targets)}`).toBeDefined();
      expect(box.lastHeartbeat).toBeGreaterThanOrEqual(event!.ts);
    }).toPass({ timeout: 105_000, intervals: [3000] }); // outbox drains every 60s
  });
}

test('real mon-client heartbeat → Xray direct UP / DOWN / UP in panel targets and feed', async ({
  adminPage, playwright,
}) => {
  const admin = adminPage.request;
  const panel = await playwright.request.newContext({ baseURL: panelUrl, ignoreHTTPSErrors: false });
  try {
    await obj(await panel.post('/login', { form: { username: E2E_USERNAME, password: E2E_PASSWORD } }));
    const { inboundId, config } = await configure(admin, panel);
    const key = { inboundKind: 'xray', inboundId, monClientId: CLIENT_NAME, path: 'direct' };
    await approveAfterProbe(() => tunnelHealth(config), () => onboardClient(adminPage, 'direct'));
    await transition(admin, panel, key, 'UNKNOWN', 'UP', 0);
    // Use mon-server's clock, not the test runner's or a stale event ID.
    const beforeStop = (await obj(await admin.get(clientsPath))).now;
    await xray(panel, 'stop');
    await transition(admin, panel, key, 'UP', 'DOWN', beforeStop);
    const beforeRestart = (await obj(await admin.get(clientsPath))).now;
    await xray(panel, 'restart');
    await transition(admin, panel, key, 'DOWN', 'UP', beforeRestart);
  } finally {
    await panel.dispose();
  }
});
