# totp-vault

Two-factor codes from scratch in Node.js: a command-line authenticator with an encrypted vault, and the server-side functions to add 2FA to your own app.

It implements RFC 4226 (HOTP) and RFC 6238 (TOTP) and is tested against the published vectors of both. No runtime dependencies, no classes.

## Command line

Needs Node.js 22 or newer.

```bash
git clone https://github.com/hassanhere99/totp-vault.git
cd totp-vault
npm link                  # makes `totp-vault` available

totp-vault add github     # asks for a passphrase, then the secret or otpauth:// link
totp-vault code github    # prints a code such as 492039
totp-vault list
totp-vault remove github
```

The first `add` creates the vault and asks for the passphrase twice. It needs at least 12 characters.

Secrets are typed at a hidden prompt, never passed as arguments, because arguments end up in shell history and in `ps`. In a script, pipe one answer per line; there is no repeat question then. The code goes to standard output and everything else to standard error. The exit status is 0 on success, 130 if you cancel a prompt and 1 for any other error.

The vault is `~/.totp-vault/vault.json`. Set `TOTP_VAULT_FILE` to use another path.

> **Keep your recovery codes.** If you forget the passphrase or lose the file, nothing can bring the vault back.

## Library

```js
import { buildOtpauth, decodeBase32, generateSecret, verifyTotp } from 'totp-vault';

// Turning 2FA on: store the secret, show the link as a QR code.
const secret = generateSecret();
const link = buildOtpauth({ issuer: 'Acme', account: user.email, secret });

// Signing in: `counter` is null when the code is wrong or already used.
const counter = verifyTotp(decodeBase32(user.secret), code, { lastCounter: user.lastCounter });
if (counter === null) return reject();
await saveLastCounter(user.id, counter);
```

| Function | What it does |
| --- | --- |
| `generateSecret(bytes = 20)` | A new random secret, in base32 |
| `buildOtpauth({ issuer, account, secret, ... })` | The `otpauth://` link for a QR code |
| `parseOtpauth(link)` | Reads such a link back |
| `totp(key, { time, algorithm, digits, period })` | `{ code, secondsLeft }` |
| `verifyTotp(key, code, { time, window, lastCounter, ... })` | The matched counter, or `null` |
| `hotp(key, counter, options)` | The RFC 4226 code for one counter |
| `counterAt(timeMs, period)` | The counter for a moment in time |
| `encodeBase32`, `decodeBase32` | RFC 4648 base32 |

`key` is bytes (use `decodeBase32` on a stored secret) and `time` is in milliseconds. The defaults are SHA1, 6 digits, 30 seconds and a window of 1, which accepts the previous and next code to allow for clock drift. Errors carry a `code` such as `BAD_SECRET`, `BAD_URI` or `BAD_OPTIONS`.

Three things the library cannot do for you:

1. **Save the counter atomically**, e.g. `UPDATE users SET last_counter = $1 WHERE id = $2 AND (last_counter IS NULL OR last_counter < $1)`, and refuse the login if no row changed. Otherwise two simultaneous requests can use the same code. `lastCounter` must be a number (or `null` before the first sign-in), so convert it if your driver returns big integers as strings.
2. **Limit attempts per account.** A six-digit code with a drift window of 1 has about three valid values in a million at any moment. Without a limit it can be guessed.
3. **Encrypt secrets in your database.** They cannot be hashed, because the server needs them.

## How a code is made

```
time ÷ 30 seconds ─> counter ─> HMAC(secret, counter) ─> 31 bits ─> last 6 digits
```

Both sides share the secret and a clock, so nothing is sent until you type the code. There is no text message to intercept or SIM card to steal. It does **not** stop phishing: a fake site can pass your code along while it is valid. Passkeys do stop that.

## Vault security

- AES-256-GCM, with a key from scrypt (N=2^17, r=8, p=1) and a new salt and IV on every save.
- The settings are authenticated along with the data, and only the exact text the tool wrote is accepted, so an edited file is refused instead of being opened with weaker settings. Reformatting it counts as editing.
- Saved through a temporary file and a rename, readable only by you (`0600`).
- A `vault.json.lock` file stops two commands from saving at once. If a command is killed outright while saving, delete that file.

It protects a stolen file, as far as your passphrase is hard to guess. It does not protect against malware running as you, which can read the passphrase as you type it. Keeping passwords and 2FA secrets on one machine also weakens the "second" in second factor.

This code has not had an independent security audit. For accounts that matter, use an established authenticator.

## Development

```bash
npm ci
npm run check   # lint + tests with coverage limits
```

## License

[MIT](LICENSE)
