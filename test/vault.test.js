import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { decryptJson, encryptJson, parseEnvelope, serializeEnvelope } from '../src/crypto.js';
import {
  addAccount,
  codeFor,
  findAccount,
  readVault,
  removeAccount,
  updateVault,
  vaultExists,
} from '../src/vault.js';

const FAST = { N: 2 ** 14, r: 8, p: 1 };
const PASS = 'correct horse battery';
const SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

const tempVault = async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'totp-'));
  t.after(() => rm(dir, { recursive: true }));
  return { dir, file: join(dir, 'vault.json') };
};

const addX = (accounts) => addAccount(accounts, { name: 'x', secret: SECRET });

test('account operations do not change their input', () => {
  const empty = Object.freeze([]);
  const one = Object.freeze(addAccount(empty, { name: 'github', secret: SECRET }));
  assert.equal(one[0].digits, 6);
  assert.deepEqual(removeAccount(one, 'github'), []);
  assert.equal(findAccount(one, 'github'), one[0]);
  assert.throws(() => addAccount(one, { name: 'github', secret: SECRET }), { code: 'NAME_TAKEN' });
  assert.throws(() => addAccount(one, { name: 'a b', secret: SECRET }), { code: 'BAD_NAME' });
  assert.throws(() => addAccount(one, { secret: SECRET }), { code: 'BAD_NAME' });
  assert.throws(() => removeAccount(one, 'nope'), { code: 'NOT_FOUND' });
  assert.equal(codeFor(one[0], 59_000).code, '287082');
});

test('accounts are kept sorted by name', () => {
  const two = addAccount(addAccount([], { name: 'b', secret: SECRET }), {
    name: 'a',
    secret: SECRET,
  });
  assert.deepEqual(
    two.map(({ name }) => name),
    ['a', 'b'],
  );
});

test('encryption uses a fresh salt and IV and detects any change', async () => {
  const first = await encryptJson(['x'], PASS, FAST);
  const second = await encryptJson(['x'], PASS, FAST);
  assert.notEqual(first.salt, second.salt);
  assert.notEqual(first.iv, second.iv);
  assert.deepEqual(await decryptJson(first, PASS), ['x']);

  await assert.rejects(decryptJson(first, 'wrong'), { code: 'CANNOT_OPEN' });
  const edits = [
    { data: second.data },
    { tag: second.tag },
    { iv: second.iv },
    { salt: second.salt },
    { kdf: { ...FAST, N: 2 ** 15 } },
    { kdf: { ...FAST, p: 2 } },
  ];
  for (const edit of edits) {
    await assert.rejects(decryptJson({ ...first, ...edit }, PASS), { code: 'CANNOT_OPEN' });
  }
});

test('an accented passphrase matches in either Unicode form', async () => {
  const envelope = await encryptJson(1, 'caf\u00e9 passphrase', FAST);
  assert.equal(await decryptJson(envelope, 'cafe\u0301 passphrase'), 1);
});

test('hostile settings are refused before any heavy work', async () => {
  const good = await encryptJson([], PASS, FAST);
  const edits = [
    { version: 9 },
    { kdf: undefined },
    { kdf: null },
    { kdf: { N: 2 ** 30, r: 8, p: 1 } },
    { kdf: { N: 2 ** 19, r: 8, p: 1 } },
    { kdf: { N: 2, r: 8, p: 1 } },
    { kdf: { N: 2 ** 14 + 1, r: 8, p: 1 } },
    { kdf: { N: 2 ** 14, r: 1024, p: 1 } },
    { kdf: { N: 2 ** 14, r: 8, p: 1_000_000 } },
    { tag: 'AAAA' },
    { data: 5 },
    // Same bytes to Node's lenient decoder, but not what was written.
    { tag: `${good.tag}\n` },
    { data: `${good.data}!` },
  ];
  for (const edit of edits) {
    await assert.rejects(decryptJson({ ...good, ...edit }, PASS), { code: 'BAD_VAULT' });
  }
});

test('only the exact serialized text is accepted', async () => {
  const envelope = await encryptJson([], PASS, FAST);
  const text = serializeEnvelope(envelope);
  assert.deepEqual(parseEnvelope(text), envelope);

  const { version, ...rest } = envelope;
  const edited = [
    text.trimEnd(),
    ` ${text}`,
    `${text}\n`,
    text.replace('{', '{"note":1,'),
    text.replace('"p":1', '"p":1,"x":2'),
    text.replace('{', '{"version":1,'),
    `${JSON.stringify({ ...rest, version })}\n`,
    'null',
    'null\n',
    '[]\n',
    '"x"\n',
    '{oops',
    '',
  ];
  edited.forEach((value) =>
    assert.throws(() => parseEnvelope(value), { code: 'BAD_VAULT' }, value),
  );
});

test('changing any single character of the file is refused', async (t) => {
  const { file } = await tempVault(t);
  await updateVault(file, PASS, addX, { kdf: FAST });
  const text = await readFile(file, 'utf8');
  // Every header character, and a sample of the ciphertext.
  const positions = [...text].map((_, i) => i).filter((i) => i < 130 || i % 17 === 0);
  for (const i of positions) {
    const swap = text[i] === 'A' ? 'B' : 'A';
    await writeFile(file, text.slice(0, i) + swap + text.slice(i + 1));
    await assert.rejects(
      readVault(file, PASS),
      (error) => ['BAD_VAULT', 'CANNOT_OPEN'].includes(error.code),
      `position ${i}`,
    );
  }
});

test('the default settings write and read a vault', async (t) => {
  const { file } = await tempVault(t);
  await updateVault(file, PASS, addX);
  assert.deepEqual(parseEnvelope(await readFile(file, 'utf8')).kdf, { N: 2 ** 17, r: 8, p: 1 });
  assert.equal((await readVault(file, PASS))[0].secret, SECRET);
});

test('the file is private, encrypted and written cleanly', async (t) => {
  const { dir } = await tempVault(t);
  const file = join(dir, 'new', 'vault.json');
  assert.equal(await vaultExists(file), false);
  await updateVault(file, PASS, addX, { kdf: FAST });
  await updateVault(file, PASS, (accounts) => accounts, { kdf: FAST });
  assert.equal(await vaultExists(file), true);
  assert.equal((await stat(file)).mode & 0o777, 0o600);
  assert.equal((await stat(join(dir, 'new'))).mode & 0o777, 0o700);
  assert.equal((await readFile(file, 'utf8')).includes(SECRET), false);
  assert.deepEqual(await readdir(join(dir, 'new')), ['vault.json']);
  assert.equal((await readVault(file, PASS))[0].secret, SECRET);
});

test('a failed change leaves the vault as it was and releases the lock', async (t) => {
  const { dir, file } = await tempVault(t);
  await updateVault(file, PASS, addX, { kdf: FAST });
  const before = await readFile(file, 'utf8');
  await assert.rejects(updateVault(file, 'wrong', () => [], { kdf: FAST }), { code: 'CANNOT_OPEN' });
  await assert.rejects(updateVault(file, PASS, (a) => removeAccount(a, 'y')), { code: 'NOT_FOUND' });
  assert.equal(await readFile(file, 'utf8'), before);
  assert.deepEqual(await readdir(dir), ['vault.json']);
});

test('a save that fails at the rename leaves no temporary file', async (t) => {
  const { dir, file } = await tempVault(t);
  // The change puts a directory where the vault goes, so only the rename fails.
  const blocked = updateVault(
    file,
    PASS,
    () => {
      mkdirSync(file);
      return [];
    },
    { kdf: FAST },
  );
  await assert.rejects(blocked, { code: 'EISDIR' });
  assert.deepEqual(await readdir(dir), ['vault.json']);
});

test('refuses weak passphrases, held locks, missing and damaged files', async (t) => {
  const { dir, file } = await tempVault(t);
  await assert.rejects(readVault(file, PASS), { code: 'NO_VAULT' });
  await assert.rejects(updateVault(file, 'elevenchars', (a) => a), { code: 'WEAK_PASSPHRASE' });
  assert.deepEqual(await readdir(dir), []);
  await writeFile(`${file}.lock`, '');
  await assert.rejects(updateVault(file, PASS, (a) => a), { code: 'LOCKED' });
  // Someone else's lock is left alone.
  assert.deepEqual(await readdir(dir), ['vault.json.lock']);
  await rm(`${file}.lock`);

  // "null" is valid JSON but must not read as "no vault", which would overwrite it.
  await writeFile(file, 'null');
  await assert.rejects(updateVault(file, PASS, (a) => a, { kdf: FAST }), { code: 'BAD_VAULT' });
  assert.equal(await readFile(file, 'utf8'), 'null');

  await rm(file);
  await mkdir(file);
  await assert.rejects(readVault(file, PASS), { code: 'EISDIR' });
});
