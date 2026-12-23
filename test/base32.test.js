import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { decodeBase32, encodeBase32 } from '../src/base32.js';

test('base32 matches the RFC 4648 vectors, without padding', () => {
  const vectors = {
    f: 'MY',
    fo: 'MZXQ',
    foo: 'MZXW6',
    foob: 'MZXW6YQ',
    fooba: 'MZXW6YTB',
    foobar: 'MZXW6YTBOI',
  };
  Object.entries(vectors).forEach(([plain, encoded]) => {
    assert.equal(encodeBase32(Buffer.from(plain)), encoded);
    assert.equal(decodeBase32(encoded).toString(), plain);
  });
});

test('base32 accepts the padded RFC 4648 forms, lower case, spaces and dashes', () => {
  const padded = ['MY======', 'MZXQ====', 'MZXW6===', 'MZXW6YQ=', 'MZXW6YTBOI======'];
  const plain = ['f', 'fo', 'foo', 'foob', 'foobar'];
  assert.deepEqual(
    padded.map((text) => decodeBase32(text).toString()),
    plain,
  );
  assert.equal(decodeBase32('mzxw 6ytb-oi======').toString(), 'foobar');
});

test('base32 round-trips random bytes', () => {
  for (let length = 1; length <= 64; length += 1) {
    const bytes = randomBytes(length);
    assert.deepEqual(decodeBase32(encodeBase32(bytes)), bytes);
  }
});

test('base32 rejects bad secrets', () => {
  // The last two upper-case into ASCII letters, so they must be caught first.
  const bad = ['', ' - ', '====', 'A', 'ABC', 'MZXW6Y', 'MZXW6YT1', 'MZ=W6YTB', 'MZXW6YTſ', 'MZXWß'];
  bad.forEach((text) => assert.throws(() => decodeBase32(text), { code: 'BAD_SECRET' }, text));
});

test('a base32 error does not repeat the secret', () => {
  assert.throws(
    () => decodeBase32('JBSWY3DP1'),
    (error) => !/JBSWY|3DP/.test(error.message) && !error.message.includes("'1'"),
  );
});
