import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildOtpauth, parseOtpauth } from '../src/otpauth.js';
import { generateSecret } from '../src/totp.js';

test('otpauth links round-trip', () => {
  const details = {
    issuer: 'Acme & Co',
    account: 'a+b@example.com',
    secret: generateSecret(),
    algorithm: 'SHA256',
    digits: 8,
    period: 60,
  };
  assert.deepEqual(parseOtpauth(buildOtpauth(details)), details);
});

test('otpauth builds the usual link and leaves out an empty issuer', () => {
  assert.equal(
    buildOtpauth({ issuer: 'Acme Co', account: 'me', secret: 'jbsw y3dp' }),
    'otpauth://totp/Acme%20Co:me?secret=JBSWY3DP&issuer=Acme%20Co&algorithm=SHA1&digits=6&period=30',
  );
  assert.equal(
    buildOtpauth({ account: 'me', secret: 'JBSWY3DP' }),
    'otpauth://totp/me?secret=JBSWY3DP&algorithm=SHA1&digits=6&period=30',
  );
});

test('otpauth refuses to build an ambiguous or incomplete link', () => {
  const secret = 'JBSWY3DP';
  [{ secret }, { account: 'a:b', secret }, { account: 'a', issuer: 'x:y', secret }, { account: 'a' }]
    .forEach((details) => assert.throws(() => buildOtpauth(details), { code: 'BAD_URI' }));
});

test('otpauth reads the issuer from the label and applies defaults', () => {
  assert.deepEqual(parseOtpauth('otpauth://totp/GitHub:me?secret=jbsw%20y3dp'), {
    issuer: 'GitHub',
    account: 'me',
    secret: 'JBSWY3DP',
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
  });
  const encoded = parseOtpauth('otpauth://totp/Big%20Co%3A%20me?secret=JBSWY3DP&issuer=Other');
  assert.equal(encoded.issuer, 'Other');
  assert.equal(encoded.account, 'me');
  assert.equal(parseOtpauth('otpauth://totp/me?secret=JBSWY3DP').issuer, '');
});

test('otpauth rejects links it cannot use', () => {
  const links = [
    'nonsense',
    'https://totp/x?secret=JBSWY3DP',
    'otpauth://hotp/x?secret=JBSWY3DP',
    'otpauth://totp/x',
    'otpauth://totp/%E0%A4%A?secret=JBSWY3DP',
  ];
  links.forEach((link) => assert.throws(() => parseOtpauth(link), { code: 'BAD_URI' }));
  assert.throws(() => parseOtpauth('otpauth://totp/x?secret=JBSWY3DP&digits=abc'), {
    code: 'BAD_OPTIONS',
  });
});

test('otpauth errors do not repeat the secret', () => {
  const links = [
    'otpauth://hotp/x?secret=JBSWY3DP',
    'otpauth://totp/x?secret=JBSWY3D1',
    'otpauth://totp/x?secret=JBSWY3DP&digits=9',
    'otpauth://totp/x?secret=JBSWY3DP&algorithm=JBSWY3DP',
  ];
  links.forEach((link) =>
    assert.throws(
      () => parseOtpauth(link),
      (error) => !error.message.includes('JBSW'),
    ),
  );
});
