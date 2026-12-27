// Exercise the real shell traps with no daemon, network, npm or real builds.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

function run(t, fail) {
  const dir = mkdtempSync(join(tmpdir(), 'm95-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, 'live'));
  copyFileSync(new URL('./run.sh', import.meta.url), join(dir, 'live/run.sh'));
  writeFileSync(join(dir, 'live/start-panel.sh'), 'exit 0\n');
  mkdirSync(join(dir, 'node_modules/.bin'), { recursive: true });
  function stub(file, body = 'exit 0') {
    writeFileSync(join(dir, file), `#!/bin/sh\n${body}\n`, { mode: 0o700 });
  }
  stub('dirname', 'printf "live\\n"');
  stub('node', 'if [ "$1" = -p ]; then printf "0123456789abcdef\\n"; fi');
  for (const cmd of ['npm', 'node_modules/.bin/tsc', 'node_modules/.bin/playwright']) stub(cmd);
  stub('docker', `
    printf '%s\\n' "$*" >> "$LOG"
    case "$*" in
      'container ls '*)
        [ "$FAIL" != absent ] || exit 0
        [ "$FAIL" != ambiguous ] || printf '%s\\n' "$BROWSER_ID"
        printf '%s\\n' "$BROWSER_ID"; exit 0 ;;
      'container rm '*) [ "$FAIL" != cleanup ] || exit 47; exit 0 ;;
      *' run '*) if [ "$FAIL" = signal ]; then kill -TERM "$PPID"; exit 0; fi ;;
    esac
    case "$*" in *" $FAIL "*) exit 42 ;; esac
  `);
  // No fallback to host tools, even if a future runner adds a new command.
  symlinkSync('/bin/sh', join(dir, 'sh'));
  const id = 'a'.repeat(64);
  const log = join(dir, 'calls');
  const result = spawnSync('/bin/sh', ['live/run.sh'], {
    cwd: dir, env: { PATH: dir, LOG: log, FAIL: fail, BROWSER_ID: id }, encoding: 'utf8', timeout: 5000,
  });
  assert.ifError(result.error);
  const project = 'm95-0123456789abcdef';
  const prefix = `compose -p ${project} --env-file /dev/null --profile live -f docker-compose.yml -f live/compose.yml `;
  const calls = readFileSync(log, 'utf8').trim().split('\n');
  assert.equal(calls.at(-1), `${prefix}down -v --rmi local`, result.stderr);
  assert.equal(calls.filter(s => s.includes(' down ')).length, 1);
  for (const call of calls) assert.ok(call.startsWith(prefix) || call.startsWith('container '), call);
  if (['signal', 'run', 'cleanup', 'success', 'absent', 'ambiguous'].includes(fail)) {
    const browser = `${project}-browser`;
    assert.ok(calls.some(s => s.includes(` run --name ${browser} `)));
    assert.deepEqual(calls.filter(s => s.startsWith('container ')), [
      `container ls -aq --no-trunc --filter label=com.docker.compose.project=${project} --filter label=com.docker.compose.service=playwright --filter name=^/${browser}$`,
      ...(['absent', 'ambiguous'].includes(fail) ? [] : [`container rm -f ${id}`]),
    ]);
  } else {
    assert.ok(!calls.some(s => s.startsWith('container ')));
  }
  return result.status;
}

for (const stage of ['build', 'pull', 'up', 'run']) {
  test(`teardown preserves ${stage} failure`, t => assert.equal(run(t, stage), 42));
}
test('interrupt cleans up the named browser before down', t => assert.equal(run(t, 'signal'), 130));
test('cleanup failure still runs down and fails the gate', t => assert.notEqual(run(t, 'cleanup'), 0));
test('no match means nothing to remove', t => assert.equal(run(t, 'absent'), 0));
test('ambiguous lookup never removes by name or partial ID', t => assert.equal(run(t, 'ambiguous'), 1));
test('success also tears down', t => assert.equal(run(t, 'success'), 0));
