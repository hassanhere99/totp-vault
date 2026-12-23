import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { encodeBase32 } from './base32.js';

export const ALGORITHMS = Object.freeze(['SHA1', 'SHA256', 'SHA512']);
export const DEFAULTS = Object.freeze({ algorithm: 'SHA1', digits: 6, period: 30 });

const bad = (message) => Object.assign(new Error(message), { code: 'BAD_OPTIONS' });

export const checkOptions = (options = {}) => {
  const { algorithm, digits, period } = { ...DEFAULTS, ...options };
  if (!ALGORITHMS.includes(algorithm)) throw bad(`Algorithm must be ${ALGORITHMS.join(', ')}`);
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) throw bad('Digits must be 6, 7 or 8');
  if (!Number.isInteger(period) || period < 1 || period > 3_600) {
    throw bad('Period must be 1 to 3600 seconds');
  }
  return { algorithm, digits, period };
};

/** A new random secret. 20 bytes is the size RFC 4226 recommends. */
export const generateSecret = (bytes = 20) => encodeBase32(randomBytes(bytes));

/** RFC 4226: HMAC the counter, then pick 31 bits at an offset the hash itself chooses. */
export const hotp = (key, counter, options) => {
  const { algorithm, digits } = checkOptions(options);
  if (!Number.isSafeInteger(counter) || counter < 0) throw bad('Counter must be zero or more');
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));

  const hash = createHmac(algorithm, key).update(message).digest();
  const offset = hash[hash.length - 1] & 0x0f;
  const number = hash.readUInt32BE(offset) & 0x7fffffff;
  return String(number % 10 ** digits).padStart(digits, '0');
};

export const counterAt = (timeMs, period = DEFAULTS.period) => Math.floor(timeMs / 1_000 / period);

/** RFC 6238: HOTP where the counter is the number of periods since 1970. */
export const totp = (key, { time = Date.now(), ...options } = {}) => {
  const checked = checkOptions(options);
  const seconds = Math.floor(time / 1_000);
  return {
    code: hotp(key, counterAt(time, checked.period), checked),
    secondsLeft: checked.period - (seconds % checked.period),
  };
};

const sameText = (a, b) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

/**
 * Server-side check. Returns the matched counter, or null.
 *
 * Save the returned counter and pass it back as `lastCounter` next time. Without
 * that, a code someone saw over your shoulder works again until it expires.
 * `window` allows for clock drift, in periods either side.
 */
export const verifyTotp = (
  key,
  code,
  { time = Date.now(), window = 1, lastCounter, ...options } = {},
) => {
  const checked = checkOptions(options);
  if (!Number.isInteger(window) || window < 0 || window > 10) throw bad('Window must be 0 to 10');
  // A database column is null before the first sign-in. Anything else that is not
  // an integer (a bigint read back as a string, say) is a bug worth hearing about.
  const used = lastCounter ?? -1;
  if (!Number.isSafeInteger(used)) throw bad('lastCounter must be an integer');
  if (typeof code !== 'string' || !/^\d+$/.test(code) || code.length !== checked.digits) {
    return null;
  }

  const current = counterAt(time, checked.period);
  let matched = null;
  // Checks every candidate even after a match, so timing says nothing about which one hit.
  // The newest match wins: two counters can share a code, and saving the older one
  // would let the same digits through a second time.
  for (let counter = current - window; counter <= current + window; counter += 1) {
    if (counter < 0) continue;
    const same = sameText(hotp(key, counter, checked), code);
    if (same && counter > used) matched = counter;
  }
  return matched;
};
