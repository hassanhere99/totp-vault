import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decodeBase32 } from '../src/base32.js';
import { checkOptions, generateSecret, hotp, totp, verifyTotp } from '../src/totp.js';

const KEY = Buffer.from('12345678901234567890');
const TIME = 1_000_000_000;
const codeAt = (offset) => totp(KEY, { time: TIME + offset * 30_000 }).code;
const counterAtTime = Math.floor(TIME / 30_000);

test('hotp matches the RFC 4226 vectors', () => {
  const expected = [
    '755224', '287082', '359152', '969429', '338314',
    '254676', '287922', '162583', '399871', '520489',
  ];
  assert.deepEqual(
    expected.map((_, counter) => hotp(KEY, counter)),
    expected,
  );
});

test('totp matches the RFC 6238 vectors', () => {
  const keys = {
    SHA1: KEY,
    SHA256: Buffer.from('12345678901234567890123456789012'),
    SHA512: Buffer.from('1234567890123456789012345678901234567890123456789012345678901234'),
  };
  const vectors = [
    [59, '94287082', '46119246', '90693936'],
    [1111111109, '07081804', '68084774', '25091201'],
    [1111111111, '14050471', '67062674', '99943326'],
    [1234567890, '89005924', '91819424', '93441116'],
    [2000000000, '69279037', '90698825', '38618901'],
    [20000000000, '65353130', '77737706', '47863826'],
  ];
  vectors.forEach(([seconds, ...codes]) =>
    Object.keys(keys).forEach((algorithm, index) => {
      const { code } = totp(keys[algorithm], { algorithm, digits: 8, time: seconds * 1_000 });
      assert.equal(code, codes[index], `${algorithm} at ${seconds}`);
    }),
  );
});

test('totp reports the time left', () => {
  assert.equal(totp(KEY, { time: 0 }).secondsLeft, 30);
  assert.equal(totp(KEY, { time: 29_999 }).secondsLeft, 1);
  assert.equal(totp(KEY, { time: 30_000 }).secondsLeft, 30);
});

test('hotp rejects a counter that is not zero or more', () => {
  [-1, 1.5, Number.NaN, 2 ** 53].forEach((counter) =>
    assert.throws(() => hotp(KEY, counter), { code: 'BAD_OPTIONS' }),
  );
});

test('a generated secret is 20 random bytes by default', () => {
  assert.equal(decodeBase32(generateSecret()).length, 20);
  assert.equal(decodeBase32(generateSecret(32)).length, 32);
  assert.notEqual(generateSecret(), generateSecret());
});

test('verify allows drift inside the window only', () => {
  const verify = (offset, options) => verifyTotp(KEY, codeAt(offset), { time: TIME, ...options });
  assert.equal(verify(-1), counterAtTime - 1);
  assert.equal(verify(0), counterAtTime);
  assert.equal(verify(1), counterAtTime + 1);
  assert.equal(verify(-2), null);
  assert.equal(verify(2), null);
  assert.equal(verify(1, { window: 0 }), null);
  assert.equal(verify(2, { window: 2 }), counterAtTime + 2);
});

test('verify works in the very first period', () => {
  assert.equal(verifyTotp(KEY, hotp(KEY, 0), { time: 0 }), 0);
});

test('verify refuses used and older codes but accepts a newer one', () => {
  const lastCounter = verifyTotp(KEY, codeAt(0), { time: TIME });
  const again = (offset) => verifyTotp(KEY, codeAt(offset), { time: TIME, lastCounter });
  assert.equal(again(0), null);
  assert.equal(again(-1), null);
  assert.equal(again(1), counterAtTime + 1);
});

test('verify returns the newest counter when two share a code', () => {
  // Found by search: this key gives 911617 at both counters.
  const counter = 910_737;
  assert.equal(hotp(KEY, counter), '911617');
  assert.equal(hotp(KEY, counter + 1), '911617');

  const time = counter * 30_000;
  const lastCounter = verifyTotp(KEY, '911617', { time });
  assert.equal(lastCounter, counter + 1);
  assert.equal(verifyTotp(KEY, '911617', { time, lastCounter }), null);
});

test('verify treats a null lastCounter as never used and rejects other types', () => {
  const options = { time: TIME, lastCounter: null };
  assert.equal(verifyTotp(KEY, codeAt(0), options), counterAtTime);
  ['59', Number.NaN, 1.5, {}].forEach((lastCounter) =>
    assert.throws(() => verifyTotp(KEY, codeAt(0), { time: TIME, lastCounter }), {
      code: 'BAD_OPTIONS',
    }),
  );
});

test('verify treats malformed codes as wrong', () => {
  const code = codeAt(0);
  const malformed = [
    undefined, null, Number(code), [code], '', '12345', `${code}0`, `${code}\n`,
    ` ${code.slice(1)}`, 'abcdef', '１２３４５６',
  ];
  malformed.forEach((value) => assert.equal(verifyTotp(KEY, value, { time: TIME }), null));
});

test('options are validated', () => {
  const bad = [
    { digits: 5 },
    { digits: 9 },
    { digits: Number.NaN },
    { period: 0 },
    { period: 3_601 },
    { algorithm: 'MD5' },
  ];
  bad.forEach((options) => assert.throws(() => totp(KEY, options), { code: 'BAD_OPTIONS' }));
  [-1, 11, 0.5].forEach((window) =>
    assert.throws(() => verifyTotp(KEY, '123456', { window }), { code: 'BAD_OPTIONS' }),
  );
  assert.deepEqual(checkOptions(), { algorithm: 'SHA1', digits: 6, period: 30 });
});
