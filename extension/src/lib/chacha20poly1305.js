// ChaCha20-Poly1305 AEAD (RFC 8439), which age requires and WebCrypto lacks.
// Only used to encrypt a few dozen bytes, so Poly1305 uses BigInt for clarity.
import { assert, assertBytes } from './assert.js';

const SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

function rotl(x, n) {
  return (x << n) | (x >>> (32 - n));
}

function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) | 0; s[d] = rotl(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) | 0; s[b] = rotl(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) | 0; s[d] = rotl(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) | 0; s[b] = rotl(s[b] ^ s[c], 7);
}

function block(key, counter, nonce) {
  const kv = new DataView(key.buffer, key.byteOffset, 32);
  const nv = new DataView(nonce.buffer, nonce.byteOffset, 12);
  const init = new Uint32Array(16);
  init.set(SIGMA);
  for (let i = 0; i < 8; i++) init[4 + i] = kv.getUint32(i * 4, true);
  init[12] = counter;
  for (let i = 0; i < 3; i++) init[13 + i] = nv.getUint32(i * 4, true);
  const s = Int32Array.from(init);
  for (let i = 0; i < 10; i++) {
    quarterRound(s, 0, 4, 8, 12); quarterRound(s, 1, 5, 9, 13); quarterRound(s, 2, 6, 10, 14); quarterRound(s, 3, 7, 11, 15);
    quarterRound(s, 0, 5, 10, 15); quarterRound(s, 1, 6, 11, 12); quarterRound(s, 2, 7, 8, 13); quarterRound(s, 3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const ov = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) ov.setUint32(i * 4, (s[i] + init[i]) >>> 0, true);
  return out;
}

function chacha20(key, nonce, counter, data) {
  const out = new Uint8Array(data.length);
  for (let off = 0; off < data.length; off += 64, counter++) {
    const ks = block(key, counter, nonce);
    for (let i = 0; i < 64 && off + i < data.length; i++) out[off + i] = data[off + i] ^ ks[i];
  }
  return out;
}

function leToBigInt(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

function poly1305(otk, msg) {
  const r = leToBigInt(otk.subarray(0, 16)) & 0x0ffffffc0ffffffc0ffffffc0fffffffn;
  const s = leToBigInt(otk.subarray(16, 32));
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const chunk = msg.subarray(off, off + 16);
    acc = ((acc + leToBigInt(chunk) + (1n << BigInt(8 * chunk.length))) * r) % p;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++, acc >>= 8n) tag[i] = Number(acc & 0xffn);
  return tag;
}

function macData(aad, ct) {
  const pad = (n) => (16 - (n % 16)) % 16;
  const out = new Uint8Array(aad.length + pad(aad.length) + ct.length + pad(ct.length) + 16);
  out.set(aad, 0);
  out.set(ct, aad.length + pad(aad.length));
  const lens = new DataView(out.buffer, out.length - 16);
  lens.setBigUint64(0, BigInt(aad.length), true);
  lens.setBigUint64(8, BigInt(ct.length), true);
  return out;
}

function checkArgs(key, nonce) {
  assertBytes(key, 'ChaCha20 key', 32);
  assertBytes(nonce, 'ChaCha20 nonce', 12);
}

// Returns ciphertext || 16-byte tag.
export function chachaSeal(key, nonce, plaintext, aad = new Uint8Array()) {
  checkArgs(key, nonce);
  assertBytes(plaintext, 'plaintext');
  const ct = chacha20(key, nonce, 1, plaintext);
  const tag = poly1305(block(key, 0, nonce).subarray(0, 32), macData(aad, ct));
  const out = new Uint8Array(ct.length + 16);
  out.set(ct);
  out.set(tag, ct.length);
  return out;
}

export function chachaOpen(key, nonce, sealed, aad = new Uint8Array()) {
  checkArgs(key, nonce);
  assertBytes(sealed, 'sealed');
  assert(sealed.length >= 16, 'ciphertext shorter than the Poly1305 tag');
  const ct = sealed.subarray(0, sealed.length - 16);
  const tag = poly1305(block(key, 0, nonce).subarray(0, 32), macData(aad, ct));
  let diff = 0;
  for (let i = 0; i < 16; i++) diff |= tag[i] ^ sealed[ct.length + i];
  assert(diff === 0, 'ChaCha20-Poly1305 authentication failed');
  return chacha20(key, nonce, 1, ct);
}
