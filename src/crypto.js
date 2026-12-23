import { createCipheriv, createDecipheriv, randomBytes, scrypt } from 'node:crypto';
import { promisify } from 'node:util';

const deriveKey = promisify(scrypt);

export const KDF = Object.freeze({ N: 2 ** 17, r: 8, p: 1 });
const VERSION = 1;

const fault = (code, message) => Object.assign(new Error(message), { code });

const isPowerOfTwo = (n) => Number.isInteger(n) && n > 1 && (n & (n - 1)) === 0;

/** The file could be tampered with, so its cost settings are bounded before use. */
const checkKdf = (kdf) => {
  const { N, r, p } = kdf ?? {};
  // At most 256 MiB: one step above what is written, so an edited file cannot
  // make opening it take a gigabyte.
  const fine =
    isPowerOfTwo(N) && N >= 2 ** 14 && N <= 2 ** 18 && r === 8 && Number.isInteger(p) && p >= 1 && p <= 4;
  if (!fine) throw fault('BAD_VAULT', 'The vault file has unsupported settings');
  return { N, r, p };
};

const keyFrom = (passphrase, salt, kdf) =>
  // Normalized, so an accented passphrase matches whichever keyboard typed it.
  deriveKey(passphrase.normalize('NFKC'), salt, 32, { ...kdf, maxmem: 256 * kdf.N * kdf.r });

/** Everything outside the ciphertext is authenticated too, so it cannot be edited. */
const headerBytes = ({ version, kdf, salt, iv }) =>
  Buffer.from(JSON.stringify([version, kdf.N, kdf.r, kdf.p, salt, iv]));

export const encryptJson = async (value, passphrase, kdf = KDF) => {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const header = {
    version: VERSION,
    kdf: checkKdf(kdf),
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
  };
  const cipher = createCipheriv('aes-256-gcm', await keyFrom(passphrase, salt, header.kdf), iv);
  cipher.setAAD(headerBytes(header));
  const data = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
  return { ...header, tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') };
};

/** The one way an envelope is written to disk. */
export const serializeEnvelope = ({ version, kdf, salt, iv, tag, data }) =>
  `${JSON.stringify({ version, kdf: { N: kdf?.N, r: kdf?.r, p: kdf?.p }, salt, iv, tag, data })}\n`;

/**
 * Accepts only the exact text that serializeEnvelope produces. GCM cannot see
 * added fields, spacing or reordering, so this refuses them.
 */
export const parseEnvelope = (text) => {
  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch {
    envelope = null;
  }
  if (!envelope || serializeEnvelope(envelope) !== text) {
    throw fault('BAD_VAULT', 'The vault file is damaged or was edited');
  }
  return envelope;
};

const field = (envelope, name, length) => {
  const text = envelope[name];
  const bytes = typeof text === 'string' ? Buffer.from(text, 'base64') : null;
  // Node's decoder skips characters it does not know, so insist on a round trip.
  if (!bytes || bytes.toString('base64') !== text || (length && bytes.length !== length)) {
    throw fault('BAD_VAULT', `The vault file is damaged (${name})`);
  }
  return bytes;
};

export const decryptJson = async (envelope, passphrase) => {
  if (envelope?.version !== VERSION) throw fault('BAD_VAULT', 'Unknown vault file version');
  const kdf = checkKdf(envelope.kdf);
  const salt = field(envelope, 'salt', 16);
  const iv = field(envelope, 'iv', 12);
  const tag = field(envelope, 'tag', 16);
  const data = field(envelope, 'data');

  const decipher = createDecipheriv('aes-256-gcm', await keyFrom(passphrase, salt, kdf), iv, {
    authTagLength: 16,
  });
  decipher.setAAD(headerBytes({ ...envelope, kdf }));
  decipher.setAuthTag(tag);
  try {
    return JSON.parse(Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8'));
  } catch {
    throw fault('CANNOT_OPEN', 'Wrong passphrase, or the vault file was changed');
  }
};
