// Thin, asserted wrappers over WebCrypto: HKDF-SHA256 key derivation and
// AES-256-GCM authenticated encryption.
import { assert, assertBytes } from './assert.js';
import { randomBytes, utf8 } from './bytes.js';

export const DEK_BYTES = 32;
export const IV_BYTES = 12;

export async function hkdfAesKey(ikm, salt, info) {
  assertBytes(ikm, 'ikm');
  assert(ikm.length >= 32, 'HKDF input key material must be at least 32 bytes', { length: ikm.length });
  assertBytes(salt, 'salt', 32);
  assert(typeof info === 'string' && info.length > 0, 'HKDF info must be a non-empty string');
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: utf8(info) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function importDek(raw) {
  assertBytes(raw, 'data key', DEK_BYTES);
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function seal(key, plaintext, aad) {
  assertBytes(plaintext, 'plaintext');
  assertBytes(aad, 'aad');
  const iv = randomBytes(IV_BYTES);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, plaintext));
  assert(ct.length === plaintext.length + 16, 'unexpected ciphertext length');
  return { iv, ct };
}

export class DecryptionError extends Error {
  constructor(message) {
    super(message);
    this.name = 'DecryptionError';
  }
}

export async function open(key, iv, ct, aad) {
  assertBytes(iv, 'iv', IV_BYTES);
  assertBytes(ct, 'ciphertext');
  assertBytes(aad, 'aad');
  assert(ct.length >= 16, 'ciphertext shorter than the GCM tag');
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, key, ct));
  } catch {
    // WebCrypto gives an opaque OperationError; translate it into something actionable.
    throw new DecryptionError('Authentication failed: wrong key, or the data was modified');
  }
}
