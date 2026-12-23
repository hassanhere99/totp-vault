import { randomUUID } from 'node:crypto';
import { mkdir, open, readFile, rename, rm } from 'node:fs/promises';
import { dirname } from 'node:path';
import { decodeBase32, encodeBase32 } from './base32.js';
import { decryptJson, encryptJson, parseEnvelope, serializeEnvelope } from './crypto.js';
import { checkOptions, totp } from './totp.js';

const fault = (code, message) => Object.assign(new Error(message), { code });

// --- Pure operations on the decrypted list ---------------------------------

export const addAccount = (accounts, { name, issuer = '', account = '', secret, ...options }) => {
  if (!/^[\w.@+-]{1,64}$/.test(name ?? '')) {
    throw fault('BAD_NAME', 'Use 1-64 letters, digits or . _ - @ + for the name');
  }
  if (accounts.some((entry) => entry.name === name)) {
    throw fault('NAME_TAKEN', `"${name}" already exists`);
  }
  const entry = {
    name,
    issuer,
    account,
    secret: encodeBase32(decodeBase32(secret)),
    ...checkOptions(options),
  };
  return [...accounts, entry].sort((a, b) => a.name.localeCompare(b.name));
};

export const findAccount = (accounts, name) => {
  const entry = accounts.find((candidate) => candidate.name === name);
  if (!entry) throw fault('NOT_FOUND', `No account called "${name}"`);
  return entry;
};

export const removeAccount = (accounts, name) => {
  findAccount(accounts, name);
  return accounts.filter((entry) => entry.name !== name);
};

export const codeFor = ({ secret, algorithm, digits, period }, time = Date.now()) =>
  totp(decodeBase32(secret), { algorithm, digits, period, time });

// --- The encrypted file ----------------------------------------------------

const readEnvelope = async (file) => {
  let text;
  try {
    text = await readFile(file, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  return parseEnvelope(text);
};

export const vaultExists = async (file) => (await readEnvelope(file)) !== null;

export const readVault = async (file, passphrase) => {
  const envelope = await readEnvelope(file);
  if (!envelope) throw fault('NO_VAULT', 'There is no vault yet. Add an account to create one');
  return decryptJson(envelope, passphrase);
};

/** Writes a temporary file and renames it, so a crash cannot leave half a vault. */
const writeAtomic = async (file, text) => {
  const temporary = `${file}.${randomUUID()}.tmp`;
  try {
    const handle = await open(temporary, 'wx', 0o600);
    try {
      await handle.writeFile(text);
      await handle.sync();
    } finally {
      await handle.close();
    }
    await rename(temporary, file);
  } catch (error) {
    await rm(temporary, { force: true });
    throw error;
  }
};

const withLock = async (file, work) => {
  const lock = `${file}.lock`;
  let handle;
  try {
    handle = await open(lock, 'wx', 0o600);
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    throw fault('LOCKED', `Another command is using the vault. If not, delete ${lock}`);
  }
  try {
    return await work();
  } finally {
    await handle.close();
    await rm(lock, { force: true });
  }
};

/** Reads, applies a pure change and saves, with other writers locked out. */
export const updateVault = async (file, passphrase, change, { kdf } = {}) => {
  await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  return withLock(file, async () => {
    const envelope = await readEnvelope(file);
    if (!envelope && passphrase.length < 12) {
      throw fault('WEAK_PASSPHRASE', 'Use a passphrase of at least 12 characters');
    }
    const accounts = change(envelope ? await decryptJson(envelope, passphrase) : []);
    await writeAtomic(file, serializeEnvelope(await encryptJson(accounts, passphrase, kdf)));
    return accounts;
  });
};
