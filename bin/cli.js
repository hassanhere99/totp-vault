#!/usr/bin/env node
import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseOtpauth } from '../src/otpauth.js';
import { createPrompter } from '../src/prompt.js';
import {
  addAccount,
  codeFor,
  findAccount,
  readVault,
  removeAccount,
  updateVault,
  vaultExists,
} from '../src/vault.js';

const USAGE = `Usage:
  totp-vault add <name>      Save an account (asks for its secret or otpauth:// link)
  totp-vault code <name>     Print the current code
  totp-vault list            List saved accounts
  totp-vault remove <name>   Delete an account

The vault is ~/.totp-vault/vault.json, or the path in TOTP_VAULT_FILE.
Without a terminal, answers are read from standard input, one per line.`;

const vaultFile = () => process.env.TOTP_VAULT_FILE || join(homedir(), '.totp-vault', 'vault.json');

/**
 * Runs a save to completion even if a signal arrives, so that Ctrl-C while the key
 * is being derived cannot leave the lock file behind.
 */
const uninterrupted = async (work) => {
  const signals = ['SIGINT', 'SIGTERM', 'SIGHUP'];
  const ignore = () => {};
  signals.forEach((signal) => process.on(signal, ignore));
  try {
    return await work();
  } finally {
    signals.forEach((signal) => process.off(signal, ignore));
  }
};

/** Issuer names can come from a scanned link, so control characters are dropped. */
const printable = (text) => text.replace(/\p{C}/gu, '');

const askPassphrase = async (prompter, file) => {
  const passphrase = await prompter.ask('Vault passphrase: ');
  if (prompter.interactive && !(await vaultExists(file))) {
    if ((await prompter.ask('New vault, repeat the passphrase: ')) !== passphrase) {
      throw new Error('The passphrases do not match');
    }
  }
  return passphrase;
};

const commands = {
  add: async ({ name, file, prompter }) => {
    const passphrase = await askPassphrase(prompter, file);
    const answer = (await prompter.ask('Secret or otpauth:// link: ')).trim();
    const details = /^otpauth:/i.test(answer) ? parseOtpauth(answer) : { secret: answer };
    await uninterrupted(() =>
      updateVault(file, passphrase, (accounts) => addAccount(accounts, { ...details, name })),
    );
    console.error(`Saved "${name}"`);
  },
  code: async ({ name, file, prompter }) => {
    const accounts = await readVault(file, await prompter.ask('Vault passphrase: '));
    const { code, secondsLeft } = codeFor(findAccount(accounts, name));
    console.log(code);
    console.error(`Valid for ${secondsLeft}s`);
  },
  list: async ({ file, prompter }) => {
    const accounts = await readVault(file, await prompter.ask('Vault passphrase: '));
    accounts.forEach(({ name, issuer, account }) =>
      console.log([name, issuer, account].map(printable).filter(Boolean).join('  ')),
    );
  },
  remove: async ({ name, file, prompter }) => {
    if (!(await vaultExists(file))) throw new Error('There is no vault yet, so nothing to remove');
    const passphrase = await prompter.ask('Vault passphrase: ');
    await uninterrupted(() =>
      updateVault(file, passphrase, (accounts) => removeAccount(accounts, name)),
    );
    console.error(`Removed "${name}"`);
  },
};

const main = async ([command, name, ...extra]) => {
  const needsName = command !== 'list';
  const valid =
    command !== undefined &&
    Object.hasOwn(commands, command) &&
    Boolean(name) === needsName &&
    extra.length === 0;
  if (!valid) {
    if (['help', '--help', '-h'].includes(command)) {
      console.log(USAGE);
    } else {
      // The arguments are not repeated: one of them may be a secret typed by mistake.
      console.error(USAGE);
      process.exitCode = 1;
    }
    return;
  }
  const prompter = createPrompter();
  try {
    await commands[command]({ name, file: vaultFile(), prompter });
  } finally {
    prompter.close();
  }
};

main(process.argv.slice(2)).catch((error) => {
  console.error(`Error: ${error.message}`);
  process.exitCode = error.code === 'CANCELLED' ? 130 : 1;
});
