// Thin, asserted wrappers over WebCrypto: HKDF-SHA256 key derivation,
// AES-256-GCM authenticated encryption and X25519 key agreement.
import { assert, assertBytes } from './assert.js';
import { concat, randomBytes, utf8 } from './bytes.js';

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

export async function hkdfBytes(ikm, salt, info) {
  assertBytes(ikm, 'ikm', 32);
  assertBytes(salt, 'salt', 32);
  assert(typeof info === 'string' && info.length > 0, 'HKDF info must be a non-empty string');
  const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: utf8(info) }, base, 256));
}

// ---- X25519. Unlike x25519.js, constant time, which long-lived private keys need.

// DER of a PKCS #8 X25519 private key, up to its 32 raw bytes.
const PKCS8_X25519 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
const X25519_BASE_POINT = new Uint8Array(32);
X25519_BASE_POINT[0] = 9;

// WebCrypto itself rejects public keys that give an all-zero result.
export async function x25519Agree(privateKey, publicKey) {
  assertBytes(publicKey, 'X25519 public key', 32);
  const pub = await crypto.subtle.importKey('raw', publicKey, { name: 'X25519' }, false, []);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'X25519', public: pub }, privateKey, 256));
}

export async function x25519KeyPair(seed = randomBytes(32)) {
  assertBytes(seed, 'X25519 seed', 32);
  const pkcs8 = concat(PKCS8_X25519, seed);
  const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'X25519' }, false, ['deriveBits']);
  pkcs8.fill(0);
  return { privateKey, publicKey: await x25519Agree(privateKey, X25519_BASE_POINT) };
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
