// Fail before any build/start if the effective Compose model loses isolation.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

const { name, services, networks, volumes } = JSON.parse(readFileSync(0, 'utf8'));
assert.equal(networks.live.name, `${name}_live`);
for (const [key, volume] of Object.entries(volumes)) {
  assert.equal(volume.name, `${name}_${key}`);
  assert.ok(!volume.external && !volume.driver_opts);
}
assert.deepEqual(Object.keys(services).sort(), ['mon-client', 'mon-server', 'panel', 'playwright']);
assert.equal(networks.live.internal, true);
assert.ok(!networks.live.external);
for (const [name, service] of Object.entries(services)) {
  assert.deepEqual(Object.keys(service.networks), ['live'], name);
  assert.ok(!service.ports?.length && !service.privileged && !service.network_mode, name);
  assert.deepEqual(service.cap_drop, ['ALL'], name);
  assert.ok(service.security_opt.includes('no-new-privileges:true'), name);
  for (const mount of service.volumes ?? []) {
    if (mount.type === 'bind') assert.equal(mount.read_only, true, mount.target);
  }
}
assert.match(services.panel.build.context, /^https:\/\/github\.com\/SBKubric\/sane-3x-ui\.git#[a-f0-9]{40}$/);
const server = services['mon-server'];
execFileSync('sh', ['-n'], { input: server.entrypoint[2].replaceAll('$$', '$') });
assert.equal(server.environment.MON_PUBLIC_IP, 'auto');
assert.equal(server.environment.MON_LISTEN, ':8443');
assert.equal(services['mon-client'].environment.MON_SERVER_URL, 'https://mon-server:8443');
for (const [service, source, target] of [
  ['mon-client', 'probe-bin', '/usr/local/bin'],
  ['playwright', 'probe-bin', '/probe-bin'],
  ['playwright', 'e2e-certs', '/certs'],
]) {
  const mount = services[service].volumes.find(m => m.target === target);
  assert.ok(mount?.type === 'volume' && mount.source === source && mount.read_only && !mount.volume?.nocopy, target);
}
