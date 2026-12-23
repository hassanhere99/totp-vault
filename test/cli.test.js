import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { codeFor, readVault } from '../src/vault.js';

const PASS = 'correct horse battery';
const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const LINK = `otpauth://totp/GitHub:me?secret=${SECRET}`;
const CLI = fileURLToPath(new URL('../bin/cli.js', import.meta.url));

const tempVault = async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'totp-cli-'));
  t.after(() => rm(dir, { recursive: true }));
  return { dir, file: join(dir, 'vault.json') };
};

const startCli = (file, args, input = '') => {
  const child = spawn(process.execPath, [CLI, ...args], {
    env: { ...process.env, TOTP_VAULT_FILE: file },
  });
  const done = new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.on('close', (status) => resolve({ status, stdout, stderr }));
  });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  return { child, done };
};

const runCli = (file, args, input) => startCli(file, args, input).done;

const assertNoSecrets = ({ stdout, stderr }) => {
  [PASS, SECRET].forEach((secret) => assert.equal(`${stdout}${stderr}`.includes(secret), false));
};

test('add, code, list and remove work end to end without showing secrets', async (t) => {
  const { dir, file } = await tempVault(t);
  const run = async (args, input) => {
    const result = await runCli(file, args, input);
    assertNoSecrets(result);
    return result;
  };

  const added = await run(['add', 'gh'], `${PASS}\n${LINK}\n`);
  assert.deepEqual(added, { status: 0, stdout: '', stderr: 'Saved "gh"\n' });

  const before = Date.now();
  const code = await run(['code', 'gh'], `${PASS}\n`);
  assert.equal(code.status, 0);
  assert.match(code.stderr, /^Valid for \d+s\n$/);
  // The period may roll over while the command runs.
  const [{ period, ...entry }] = await readVault(file, PASS);
  const expected = [before, Date.now()].map(
    (time) => `${codeFor({ ...entry, period }, time).code}\n`,
  );
  assert.ok(expected.includes(code.stdout), code.stdout);

  assert.equal((await run(['list'], `${PASS}\n`)).stdout, 'gh  GitHub  me\n');

  const wrong = await run(['code', 'gh'], 'wrong\n');
  assert.equal(wrong.status, 1);
  assert.match(wrong.stderr, /Wrong passphrase/);

  assert.equal((await run(['add', 'gh'], `${PASS}\n${SECRET}\n`)).status, 1);
  assert.equal((await run(['remove', 'gh'], `${PASS}\n`)).status, 0);
  assert.equal((await run(['list'], `${PASS}\n`)).stdout, '');
  assert.deepEqual(await readdir(dir), ['vault.json']);
});

test('control characters from a scanned link never reach the terminal', async (t) => {
  const { file } = await tempVault(t);
  const link = `otpauth://totp/Evil%1B%5B2J:me%0Ainjected?secret=${SECRET}`;
  await runCli(file, ['add', 'x'], `${PASS}\n${link}\n`);
  const { stdout } = await runCli(file, ['list'], `${PASS}\n`);
  assert.equal(stdout, 'x  Evil[2J  meinjected\n');
});

test('bad input is refused without repeating it', async (t) => {
  const { dir, file } = await tempVault(t);
  const failures = [
    [['add', 'x'], `${PASS}\n${SECRET}1\n`],
    [['add', 'x'], `${PASS}\notpauth://hotp/x?secret=${SECRET}\n`],
    [['add', 'x', SECRET], ''],
    [[SECRET], ''],
    [['add', 'x'], `${PASS}\n`],
    [['code', 'x'], `${PASS}\n`],
    [['remove', 'x'], `${PASS}\n`],
  ];
  for (const [args, input] of failures) {
    const result = await runCli(file, args, input);
    assert.equal(result.status, 1, args.join(' '));
    assert.equal(result.stdout, '');
    assertNoSecrets(result);
  }
  assert.deepEqual(await readdir(dir), []);
});

test('help succeeds and wrong usage fails', async (t) => {
  const { file } = await tempVault(t);
  for (const args of [['help'], ['--help'], ['-h']]) {
    const result = await runCli(file, args);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /^Usage:/);
  }
  for (const args of [[], ['code'], ['list', 'x'], ['toString'], ['nope', 'x']]) {
    const result = await runCli(file, args);
    assert.equal(result.status, 1, args.join(' '));
    assert.match(result.stderr, /^Usage:/);
  }
});

test('a signal during a save does not leave the lock behind', async (t) => {
  const { dir, file } = await tempVault(t);
  const { child, done } = startCli(file, ['add', 'x'], `${PASS}\n${SECRET}\n`);
  // The lock is held while the key is derived, which takes far longer than a poll.
  while (!existsSync(`${file}.lock`) && child.exitCode === null) await delay(5);
  assert.equal(child.kill('SIGINT'), true);
  assert.equal((await done).status, 0);
  assert.deepEqual(await readdir(dir), ['vault.json']);
});
