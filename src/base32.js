const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
// Lengths (mod 8) that a whole number of bytes can never produce.
const IMPOSSIBLE_LENGTHS = new Set([1, 3, 6]);

const bad = (message) => Object.assign(new Error(message), { code: 'BAD_SECRET' });

/** RFC 4648 base32 without padding, which is what authenticator apps use. */
export const encodeBase32 = (bytes) => {
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += ALPHABET[(value >>> bits) & 31];
    }
  }
  return bits > 0 ? output + ALPHABET[(value << (5 - bits)) & 31] : output;
};

/** Accepts lower case, spaces and dashes, since sites print secrets that way. */
export const decodeBase32 = (text) => {
  // The lookbehind keeps a long run of "=" from being rescanned at every position.
  const compact = text.replace(/[\s-]/g, '').replace(/(?<!=)=+$/, '');
  if (!compact) throw bad('The secret is empty');
  if (IMPOSSIBLE_LENGTHS.has(compact.length % 8)) throw bad('The secret is incomplete');

  let bits = 0;
  let value = 0;
  const output = [];
  // Checked before upper-casing, which turns some non-ASCII letters into ASCII ones.
  // The bad character is not echoed: it is part of a secret.
  if (!/^[A-Za-z2-7]+$/.test(compact)) {
    throw bad('The secret has a character that is not base32 (A-Z, 2-7)');
  }
  for (const character of compact.toUpperCase()) {
    const index = ALPHABET.indexOf(character);
    value = ((value << 5) | index) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      output.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(output);
};
