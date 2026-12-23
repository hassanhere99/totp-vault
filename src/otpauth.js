import { decodeBase32, encodeBase32 } from './base32.js';
import { DEFAULTS, checkOptions } from './totp.js';

const bad = (message) => Object.assign(new Error(message), { code: 'BAD_URI' });

const integer = (text, fallback) => (text === null ? fallback : Number(text));

const decode = (text) => {
  try {
    return decodeURIComponent(text);
  } catch {
    throw bad('The otpauth label is not valid');
  }
};

/** Reads the otpauth:// link that a 2FA QR code contains. */
export const parseOtpauth = (text) => {
  if (!URL.canParse(text)) throw bad('That is not a valid otpauth link');
  const url = new URL(text);
  if (url.protocol !== 'otpauth:') throw bad('The link must start with otpauth://');
  if (url.hostname.toLowerCase() !== 'totp') throw bad('Only time-based (totp) codes are supported');

  const query = url.searchParams;
  const secret = query.get('secret');
  if (!secret) throw bad('The link has no secret');

  const label = decode(url.pathname.slice(1));
  const colon = label.indexOf(':');
  const issuer = query.get('issuer') ?? (colon < 0 ? '' : label.slice(0, colon));
  return {
    issuer: issuer.trim(),
    account: label.slice(colon + 1).trim(),
    secret: encodeBase32(decodeBase32(secret)),
    ...checkOptions({
      algorithm: (query.get('algorithm') ?? DEFAULTS.algorithm).toUpperCase(),
      digits: integer(query.get('digits'), DEFAULTS.digits),
      period: integer(query.get('period'), DEFAULTS.period),
    }),
  };
};

/** Builds the link to show as a QR code when a user turns on 2FA in your app. */
export const buildOtpauth = ({ issuer = '', account, secret, ...options }) => {
  if (!account) throw bad('An account name is required');
  if (typeof secret !== 'string') throw bad('A secret is required');
  if (issuer.includes(':') || account.includes(':')) throw bad('Names cannot contain a colon');
  const { algorithm, digits, period } = checkOptions(options);
  const label = [issuer, account].filter(Boolean).map(encodeURIComponent).join(':');
  const query = Object.entries({
    secret: encodeBase32(decodeBase32(secret)),
    ...(issuer && { issuer }),
    algorithm,
    digits,
    period,
  }).map(([name, value]) => `${name}=${encodeURIComponent(value)}`);
  return `otpauth://totp/${label}?${query.join('&')}`;
};
