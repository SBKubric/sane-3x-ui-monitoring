import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { get } from 'node:https';
import { expect } from '@playwright/test';

export const panelPort = 10443;
const localPort = 10801;
type Material = { path: string; items: { kind: string; inboundId: number; link: string }[] };

// Only the UUID comes from the rendered link. Never dial an address supplied
// by the API or fall back to a direct outbound if the tunnel fails.
export function readinessConfig(material: Material, inboundId: number, serverIP: string) {
  const item = material.items?.[0];
  const invalid = new Error('expected a single direct probe for the fixture VLESS inbound');
  if (material.path !== 'direct' || material.items?.length !== 1 || item.kind !== 'xray'
    || item.inboundId !== inboundId || !URL.canParse(item.link)) throw invalid;
  const link = new URL(item.link);
  if (link.protocol !== 'vless:' || link.host !== `panel:${panelPort}` || !link.username) throw invalid;
  return {
    inbounds: [{ listen: '127.0.0.1', port: localPort, protocol: 'dokodemo-door',
      settings: { address: serverIP, port: 8443, network: 'tcp' } }],
    outbounds: [{ protocol: 'vless', settings: { vnext: [{
      address: 'panel', port: panelPort, users: [{ id: link.username, encryption: 'none' }],
    }] } }],
  };
}

// A fresh TLS connection through the provisioned account, not a TCP connect
// to the pre-existing listener. /healthz has no client or heartbeat effects.
function health(ca: Buffer) {
  return new Promise<number>(resolve => {
    const request = get({
      host: '127.0.0.1', port: localPort, path: '/healthz', agent: false,
      servername: 'mon-server', ca, rejectUnauthorized: true, signal: AbortSignal.timeout(3000),
    }, response => {
      response.resume();
      resolve(response.statusCode ?? 0);
    });
    request.on('error', () => resolve(0)); // not listening, rejected account or failed TLS
  });
}

export async function tunnelHealth(config: ReturnType<typeof readinessConfig>) {
  const ca = readFileSync('/certs/mon-server.pem');
  const path = '/dev/shm/m95-readiness.json'; // private to the disposable browser container
  writeFileSync(path, JSON.stringify(config), { flag: 'wx', mode: 0o600 });
  try {
    const child = spawn('/probe-bin/xray', ['run', '-c', path], { stdio: 'ignore' });
    const closed = new Promise<void>(resolve => child.once('close', () => resolve()));
    try {
      await once(child, 'spawn');
      let status = 0;
      await expect.poll(async () => {
        if (child.exitCode !== null || child.signalCode) throw new Error('readiness Xray exited');
        status = await health(ca);
        return status;
      }, { timeout: 25_000, message: 'probe account must reach mon-server /healthz through panel Xray' }).toBe(200);
      return status;
    } finally {
      if (child.pid && child.exitCode === null) child.kill('SIGKILL');
      await closed;
    }
  } finally {
    unlinkSync(path);
  }
}

export async function approveAfterProbe(probe: () => Promise<number>, approve: () => Promise<void>) {
  if (await probe() !== 200) throw new Error('Xray tunnel /healthz not ready');
  await approve();
}
