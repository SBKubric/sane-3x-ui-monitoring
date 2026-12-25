import { test, expect } from '@playwright/test';
import { checkContract, currentTransition } from './checks';
import { approveAfterProbe, readinessConfig } from './readiness';

const item = {
  kind: 'xray', inboundId: 7,
  link: 'vless://11111111-2222-4333-8444-555555555555@panel:10443?type=tcp&encryption=none',
};
const direct = { path: 'direct', items: [item] };

test('readiness uses only the provisioned direct VLESS account and fixed in-stack destination', () => {
  const config = readinessConfig(direct, 7, '192.0.2.10');
  expect(config.inbounds).toMatchObject([{ listen: '127.0.0.1', settings: { address: '192.0.2.10', port: 8443 } }]);
  expect(config.outbounds).toMatchObject([{ protocol: 'vless', settings: { vnext: [{
    address: 'panel', port: 10443, users: [{ id: new URL(item.link).username }],
  }] } }]);
  for (const other of [
    { ...direct, path: 'proxy' }, { ...direct, items: [] },
    { ...direct, items: [{ ...item, inboundId: 8 }] },
    { ...direct, items: [{ ...item, link: item.link.replace('@panel', '@example.invalid') }] },
  ]) expect(() => readinessConfig(other, 7, '192.0.2.10')).toThrow(/direct probe/);
});

test('no approval on a rendered link, a failed tunnel, or an unfinished readiness check', async () => {
  const actions: string[] = [];
  const approve = async () => { actions.push('approved'); };
  await expect(approveAfterProbe(async () => 503, approve)).rejects.toThrow(/healthz/);
  await expect(approveAfterProbe(async () => { throw new Error('not loaded'); }, approve)).rejects.toThrow(/not loaded/);
  let finish!: (code: number) => void;
  const pending = new Promise<number>(resolve => { finish = resolve; });
  const onboarding = approveAfterProbe(() => pending, approve);
  await Promise.resolve();
  expect(actions).toEqual([]);
  finish(200);
  await onboarding;
  expect(actions).toEqual(['approved']);
});

test('contract drift is explicit, including a missing or inconsistent header', () => {
  checkContract('3', 3);
  for (const [header, body] of [['2', 3], [undefined, 3], ['3', 4], ['2', 2]] as const) {
    expect(() => checkContract(header, body)).toThrow(/X-Mon-Contract.*state.contract.*expected 3/);
  }
});

test('a previous UP, a different path/client or a stale target cannot prove recovery', () => {
  const key = { inboundKind: 'xray', inboundId: 7, monClientId: 'box', path: 'direct' };
  const target = { ...key, state: 'UP', since: 30, retired: false };
  const event = { ...key, kind: 'target', from: 'DOWN', to: 'UP', ts: 30 };
  const find = (e = event, t = target) => currentTransition(key, [t], [e], 'DOWN', 'UP', 20);
  expect(find()).toEqual(event);
  expect(find({ ...event, ts: 10 }, { ...target, since: 10 })).toBeUndefined();
  expect(find({ ...event, path: 'proxy' })).toBeUndefined();
  expect(find({ ...event, monClientId: 'other' })).toBeUndefined();
  expect(find({ ...event, inboundId: 8 })).toBeUndefined();
  expect(find({ ...event, from: 'UNKNOWN' })).toBeUndefined();
  expect(find(event, { ...target, since: 10 })).toBeUndefined();
  expect(find(event, { ...target, retired: true })).toBeUndefined();
  expect(find(event, { ...target, state: 'DOWN' })).toBeUndefined();
});
