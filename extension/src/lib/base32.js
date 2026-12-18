// RFC 4648 base32, as used by otpauth:// secrets and our recovery codes.
import { assert, assertBytes } from './assert.js';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(input) {
  assert(typeof input === 'string', 'base32 input must be a string');
  const clean = input.toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
  assert(clean.length > 0, 'base32 input is empty');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = ALPHABET.indexOf(ch);
    assert(idx !== -1, 'invalid base32 character', { char: ch === ' ' ? 'space' : 'non-alphabet' });
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  // Leftover bits (< 8) are ignored, as other authenticator apps do: some sites
  // generate secrets as random base32 characters, so the last character can
  // carry non-zero bits that do not form a whole byte.
  return new Uint8Array(out);
}

export function base32Encode(bytes) {
  assertBytes(bytes, 'bytes');
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}
