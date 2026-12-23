import assert from 'node:assert/strict';
import { test } from 'node:test';
// Imported by package name, so a broken "exports" entry fails here.
import * as api from 'totp-vault';

test('the package exports the library', () => {
  assert.deepEqual(Object.keys(api).sort(), [
    'buildOtpauth',
    'counterAt',
    'decodeBase32',
    'encodeBase32',
    'generateSecret',
    'hotp',
    'parseOtpauth',
    'totp',
    'verifyTotp',
  ]);
});

test('a code made from the enrolment link is accepted by the server check', () => {
  const secret = api.generateSecret();
  const link = api.buildOtpauth({ issuer: 'Acme', account: 'me', secret });
  const key = api.decodeBase32(api.parseOtpauth(link).secret);
  const time = 1_700_000_000_000;
  const { code } = api.totp(key, { time });
  assert.equal(api.verifyTotp(api.decodeBase32(secret), code, { time }), api.counterAt(time));
});
